package app

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	pb "github.com/tomasmaciej/ackrelay/api/gen/notification/v1"
	"github.com/tomasmaciej/ackrelay/internal/config"
	"github.com/tomasmaciej/ackrelay/pkg/client"
	frame "github.com/tomasmaciej/ackrelay/pkg/protocol/tcp"

	ws "github.com/coder/websocket"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

type testGateway struct {
	ctx                   context.Context
	cancel                context.CancelFunc
	done                  chan error
	backend               *client.Client
	grpc, web, tcp, admin string
	tls                   *tls.Config
	token                 string
}

func testCertificate(t *testing.T) (string, string, *tls.Config) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cp, kp := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err = os.WriteFile(cp, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(kp, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})) {
		t.Fatal("certificate")
	}
	return cp, kp, &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}
}
func startGateway(t *testing.T, secure bool) *testGateway {
	t.Helper()
	return startGatewayConfigured(t, secure, nil, nil)
}

func startGatewayConfigured(t *testing.T, secure bool, configure func(*config.Config), wrap func(int, net.Listener) net.Listener) *testGateway {
	t.Helper()
	c := devConfig(t)
	c.AdminAddr = "127.0.0.1:0"
	c.ShutdownTimeout = 8 * time.Second
	if configure != nil {
		configure(&c)
	}
	g := &testGateway{done: make(chan error, 1), token: c.ServiceToken}
	if secure {
		cp, kp, tc := testCertificate(t)
		g.tls = tc
		for _, e := range []*config.Endpoint{&c.GRPC, &c.HTTP, &c.TCP} {
			e.Insecure = false
			e.CertFile = cp
			e.KeyFile = kp
		}
	}
	var cancelRequests context.CancelFunc
	g.ctx, cancelRequests = context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancelRequests)
	var appCtx context.Context
	appCtx, g.cancel = context.WithCancel(g.ctx)
	bound := make(chan string, 4)
	go func() {
		index := 0
		g.done <- run(appCtx, c, slog.New(slog.NewTextHandler(io.Discard, nil)), func(network, addr string) (net.Listener, error) {
			l, e := net.Listen(network, addr)
			if e == nil {
				bound <- l.Addr().String()
				if wrap != nil {
					l = wrap(index, l)
				}
				index++
			}
			return l, e
		})
	}()
	t.Cleanup(func() {
		g.cancel()
		select {
		case e := <-g.done:
			if e != nil {
				t.Error(e)
			}
		case <-time.After(10 * time.Second):
			t.Error("gateway shutdown timeout")
		}
	})
	for _, p := range []*string{&g.grpc, &g.web, &g.tcp, &g.admin} {
		select {
		case *p = <-bound:
		case <-g.ctx.Done():
			t.Fatal("bind timeout")
		}
	}
	hc := &http.Client{Timeout: 200 * time.Millisecond}
	defer hc.CloseIdleConnections()
	for {
		r, e := hc.Get("http://" + g.admin + "/readyz")
		if e == nil {
			r.Body.Close()
			if r.StatusCode == 204 {
				break
			}
		}
		select {
		case <-g.ctx.Done():
			t.Fatal("readiness timeout")
		case <-time.After(10 * time.Millisecond):
		}
	}
	backend, e := client.New(client.Config{Address: g.grpc, ServiceToken: g.token, Insecure: !secure, TLS: g.tls})
	if e != nil {
		t.Fatal(e)
	}
	g.backend = backend
	t.Cleanup(func() { backend.Close() })
	return g
}
func (g *testGateway) mint(t *testing.T, tr pb.Transport, device string) string {
	t.Helper()
	r, e := g.backend.MintTicket(g.ctx, &pb.MintTicketRequest{UserId: "test", DeviceId: device, Transport: tr})
	if e != nil {
		t.Fatal(e)
	}
	return r.Ticket
}
func (g *testGateway) dialWS(token string) (*ws.Conn, error) {
	scheme := "ws"
	opts := &ws.DialOptions{}
	if g.tls != nil {
		scheme = "wss"
		opts.HTTPClient = &http.Client{Transport: &http.Transport{TLSClientConfig: g.tls.Clone()}}
	}
	c, _, e := ws.Dial(g.ctx, scheme+"://"+g.web+"/ws?ticket="+url.QueryEscape(token), opts)
	return c, e
}
func (g *testGateway) webClient(t *testing.T, token string) *ws.Conn {
	t.Helper()
	c, _ := g.webClientWithID(t, token)
	return c
}
func (g *testGateway) webClientWithID(t *testing.T, token string) (*ws.Conn, string) {
	t.Helper()
	c, e := g.dialWS(token)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { c.CloseNow() })
	typ, b, e := c.Read(g.ctx)
	var r struct {
		Type    string `json:"type"`
		Version int    `json:"protocol_version"`
		Session string `json:"session_id"`
	}
	if e != nil || typ != ws.MessageText || json.Unmarshal(b, &r) != nil || r.Type != "ready" || r.Version != 1 || r.Session == "" {
		t.Fatalf("invalid Ready: %v", e)
	}
	return c, r.Session
}
func sendProto(c net.Conn, m proto.Message) error {
	return frame.WriteMessage(c, m, frame.DefaultMaxFrameBytes)
}
func readProto(t *testing.T, c net.Conn) *pb.ServerFrame {
	t.Helper()
	f := new(pb.ServerFrame)
	if e := frame.ReadMessage(c, f, frame.DefaultMaxFrameBytes); e != nil {
		t.Fatal(e)
	}
	return f
}
func (g *testGateway) tcpClient(t *testing.T) net.Conn {
	t.Helper()
	c, _ := g.tcpClientWithID(t)
	return c
}
func (g *testGateway) tcpClientWithID(t *testing.T) (net.Conn, string) {
	t.Helper()
	d := &net.Dialer{Timeout: 3 * time.Second}
	var c net.Conn
	var e error
	if g.tls != nil {
		c, e = tls.DialWithDialer(d, "tcp", g.tcp, g.tls.Clone())
	} else {
		c, e = d.Dial("tcp", g.tcp)
	}
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { c.Close() })
	if e = c.SetDeadline(time.Now().Add(10 * time.Second)); e != nil {
		t.Fatal(e)
	}
	if e = sendProto(c, &pb.ClientHello{ProtocolVersion: 1, Ticket: g.mint(t, pb.Transport_TRANSPORT_TCP, "native")}); e != nil {
		t.Fatal(e)
	}
	r := readProto(t, c).GetReady()
	if r == nil || r.ProtocolVersion != 1 || r.SessionId == "" {
		t.Fatal("invalid TCP Ready")
	}
	if g.tls != nil && c.(*tls.Conn).ConnectionState().Version != tls.VersionTLS13 {
		t.Fatal("expected TLS 1.3")
	}
	return c, r.SessionId
}
func request(mode pb.DeliveryMode) *pb.PublishRequest {
	return &pb.PublishRequest{Event: &pb.Event{EventId: "event-1", EventType: "test", PayloadJson: []byte(`{}`)}, Targets: []*pb.Target{{UserId: "test"}}, DeliveryMode: mode, AckTimeoutMs: 0}
}

type publishOutcome struct {
	r *pb.PublishResponse
	e error
}

func (g *testGateway) publish(r *pb.PublishRequest) <-chan publishOutcome {
	ch := make(chan publishOutcome, 1)
	go func() { v, e := g.backend.Publish(g.ctx, r); ch <- publishOutcome{v, e} }()
	return ch
}
func (g *testGateway) outcome(t *testing.T, ch <-chan publishOutcome, want pb.DeliveryStatus, matched uint32) {
	t.Helper()
	select {
	case v := <-ch:
		if v.e != nil || v.r == nil || len(v.r.Deliveries) != 1 {
			t.Fatalf("publish: %v %v", v.r, v.e)
		}
		d := v.r.Deliveries[0]
		if d.Status != want || d.MatchedConnections != matched || v.r.PolicySatisfied != (want == pb.DeliveryStatus_DELIVERY_STATUS_ACKNOWLEDGED || want == pb.DeliveryStatus_DELIVERY_STATUS_QUEUED) {
			t.Fatalf("unexpected result: %v", v.r)
		}
	case <-g.ctx.Done():
		t.Fatal(g.ctx.Err())
	}
}

type webDelivery struct {
	Type        string `json:"type"`
	DeliveryID  string `json:"delivery_id"`
	AckRequired bool   `json:"ack_required"`
	Event       struct {
		ID string `json:"id"`
	} `json:"event"`
}

func (g *testGateway) readWS(t *testing.T, c *ws.Conn) webDelivery {
	t.Helper()
	typ, b, e := c.Read(g.ctx)
	var d webDelivery
	if e != nil || typ != ws.MessageText || json.Unmarshal(b, &d) != nil || d.Type != "event" || d.Event.ID != "event-1" || d.DeliveryID == "" {
		t.Fatalf("invalid delivery: %v", e)
	}
	return d
}
func (g *testGateway) ackWS(t *testing.T, c *ws.Conn, d webDelivery) {
	t.Helper()
	b, e := json.Marshal(map[string]string{"type": "ack", "delivery_id": d.DeliveryID, "event_id": d.Event.ID})
	if e != nil {
		t.Fatal(e)
	}
	if e = c.Write(g.ctx, ws.MessageText, b); e != nil {
		t.Fatal(e)
	}
}
func TestGatewayWebSocket(t *testing.T) {
	g := startGateway(t, false)
	bad, e := client.New(client.Config{Address: g.grpc, ServiceToken: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", Insecure: true})
	if e != nil {
		t.Fatal(e)
	}
	defer bad.Close()
	if _, e = bad.Health(g.ctx, &pb.HealthRequest{}); status.Code(e) != codes.Unauthenticated {
		t.Fatalf("auth: %v", e)
	}
	token := g.mint(t, pb.Transport_TRANSPORT_WEBSOCKET, "web")
	c := g.webClient(t, token)
	ch := g.publish(request(pb.DeliveryMode_DELIVERY_MODE_REQUIRE_ACK))
	d := g.readWS(t, c)
	if !d.AckRequired {
		t.Fatal("missing ACK requirement")
	}
	g.ackWS(t, c, d)
	g.outcome(t, ch, pb.DeliveryStatus_DELIVERY_STATUS_ACKNOWLEDGED, 1)
	replay, e := g.dialWS(token)
	if e == nil {
		defer replay.CloseNow()
		if _, _, e = replay.Read(g.ctx); e == nil {
			t.Fatal("replay received frame")
		}
	}
	if g.ctx.Err() != nil {
		t.Fatal(g.ctx.Err())
	}
}
func TestGatewayTCP(t *testing.T) {
	g := startGateway(t, true)
	c := g.tcpClient(t)
	ch := g.publish(request(pb.DeliveryMode_DELIVERY_MODE_REQUIRE_ACK))
	d := readProto(t, c).GetDelivery()
	if d == nil || d.Event == nil || d.Event.EventId != "event-1" || !d.AckRequired {
		t.Fatal("invalid TCP delivery")
	}
	if e := sendProto(c, &pb.ClientFrame{Body: &pb.ClientFrame_Ack{Ack: &pb.Ack{DeliveryId: d.DeliveryId, EventId: d.Event.EventId}}}); e != nil {
		t.Fatal(e)
	}
	g.outcome(t, ch, pb.DeliveryStatus_DELIVERY_STATUS_ACKNOWLEDGED, 1)
}
func TestGatewayMixedTransports(t *testing.T) {
	g := startGateway(t, true)
	w := g.webClient(t, g.mint(t, pb.Transport_TRANSPORT_WEBSOCKET, "web"))
	c := g.tcpClient(t)
	ch := g.publish(request(pb.DeliveryMode_DELIVERY_MODE_REQUIRE_ACK))
	wd := g.readWS(t, w)
	td := readProto(t, c).GetDelivery()
	if td == nil || td.DeliveryId == wd.DeliveryID || td.Event.GetEventId() != wd.Event.ID {
		t.Fatal("inconsistent delivery")
	}
	g.ackWS(t, w, wd)
	g.outcome(t, ch, pb.DeliveryStatus_DELIVERY_STATUS_ACKNOWLEDGED, 2)
}
func TestGatewayBestEffortAndTimeout(t *testing.T) {
	g := startGateway(t, false)
	w := g.webClient(t, g.mint(t, pb.Transport_TRANSPORT_WEBSOCKET, "web"))
	ch := g.publish(request(pb.DeliveryMode_DELIVERY_MODE_BEST_EFFORT))
	if g.readWS(t, w).AckRequired {
		t.Fatal("unexpected ACK requirement")
	}
	g.outcome(t, ch, pb.DeliveryStatus_DELIVERY_STATUS_QUEUED, 1)
	r := request(pb.DeliveryMode_DELIVERY_MODE_REQUIRE_ACK)
	r.AckTimeoutMs = 250
	ch = g.publish(r)
	g.readWS(t, w)
	g.outcome(t, ch, pb.DeliveryStatus_DELIVERY_STATUS_ACK_TIMEOUT, 1)
}
func TestGatewayPresenceAndDisconnect(t *testing.T) {
	g := startGateway(t, false)
	w := g.webClient(t, g.mint(t, pb.Transport_TRANSPORT_WEBSOCKET, "web"))
	target := &pb.Target{UserId: "test"}
	p, e := g.backend.Presence(g.ctx, &pb.PresenceRequest{Target: target})
	if e != nil || len(p.GetSessions()) != 1 {
		t.Fatalf("presence: %v %v", p, e)
	}
	r, e := g.backend.Disconnect(g.ctx, &pb.DisconnectRequest{Target: target})
	if e != nil || r.GetClosingConnections() != 1 {
		t.Fatalf("disconnect: %v %v", r, e)
	}
	if _, _, e = w.Read(g.ctx); ws.CloseStatus(e) != ws.StatusPolicyViolation {
		t.Fatalf("close: %v", e)
	}
}
func TestGatewayGracefulShutdown(t *testing.T) {
	g := startGateway(t, false)
	w := g.webClient(t, g.mint(t, pb.Transport_TRANSPORT_WEBSOCKET, "web"))
	ch := g.publish(request(pb.DeliveryMode_DELIVERY_MODE_REQUIRE_ACK))
	d := g.readWS(t, w)
	g.cancel()
	hc := &http.Client{Timeout: 200 * time.Millisecond}
	defer hc.CloseIdleConnections()
	deadline := time.Now().Add(2 * time.Second)
	for {
		r, e := hc.Get("http://" + g.admin + "/readyz")
		if e == nil {
			r.Body.Close()
			if r.StatusCode == 503 {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("not draining")
		}
		time.Sleep(10 * time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	b, _ := json.Marshal(map[string]string{"type": "ack", "delivery_id": d.DeliveryID, "event_id": d.Event.ID})
	if e := w.Write(ctx, ws.MessageText, b); e != nil {
		t.Fatal(e)
	}
	select {
	case v := <-ch:
		if v.e != nil || !v.r.GetPolicySatisfied() {
			t.Fatalf("drain: %v %v", v.r, v.e)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

func TestGatewayRejectsInvalidUTF8WithoutDisconnect(t *testing.T) {
	g := startGateway(t, false)
	w := g.webClient(t, g.mint(t, pb.Transport_TRANSPORT_WEBSOCKET, "web"))
	bad := request(pb.DeliveryMode_DELIVERY_MODE_BEST_EFFORT)
	bad.Event.PayloadJson = []byte{'"', 0xff, '"'}
	if _, e := g.backend.Publish(g.ctx, bad); status.Code(e) != codes.InvalidArgument {
		t.Fatal(e)
	}
	ch := g.publish(request(pb.DeliveryMode_DELIVERY_MODE_REQUIRE_ACK))
	d := g.readWS(t, w)
	if d.Event.ID != "event-1" {
		t.Fatal(d)
	}
	g.ackWS(t, w, d)
	g.outcome(t, ch, pb.DeliveryStatus_DELIVERY_STATUS_ACKNOWLEDGED, 1)
}
