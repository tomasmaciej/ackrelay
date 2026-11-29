package app

import (
	"bytes"
	"encoding/binary"
	"net"
	"strings"
	"sync"
	"testing"

	pb "github.com/tomasmaciej/ackrelay/api/gen/notification/v1"
	"github.com/tomasmaciej/ackrelay/internal/config"
	"github.com/tomasmaciej/ackrelay/internal/security"
	"github.com/tomasmaciej/ackrelay/pkg/client"
	"google.golang.org/protobuf/proto"
)

// Stop the server goroutine after Ready has actually been sent, before Write
// returns. The test publishes to the exact session while activation is blocked.
type readyBarrier struct {
	entered, release  chan struct{}
	once, enteredOnce sync.Once
}

func (b *readyBarrier) unblock() { b.once.Do(func() { close(b.release) }) }

type readyListener struct {
	net.Listener
	b         *readyBarrier
	websocket bool
}

func (l *readyListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &readyConn{Conn: c, b: l.b, websocket: l.websocket}, nil
}

type readyConn struct {
	net.Conn
	b                 *readyBarrier
	websocket, passed bool
	prefix            []byte
	mu                sync.Mutex
}

func (c *readyConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if err != nil || n != len(p) {
		return n, err
	}
	c.mu.Lock()
	if c.passed {
		c.mu.Unlock()
		return n, err
	}
	var ready bool
	if c.websocket {
		// The HTTP upgrade precedes the unmasked JSON Ready. Do not stop a
		// split write until the complete JSON object has reached the socket.
		if len(c.prefix)+len(p) <= 4096 {
			c.prefix = append(c.prefix, p...)
			if i := bytes.Index(c.prefix, []byte(`{"type":"ready"`)); i >= 0 {
				ready = bytes.IndexByte(c.prefix[i:], '}') >= 0
			}
		}
	} else if len(p) >= 4 && uint64(binary.BigEndian.Uint32(p[:4])) == uint64(len(p)-4) {
		var f pb.ServerFrame
		ready = proto.Unmarshal(p[4:], &f) == nil && f.GetReady() != nil
	}
	if ready {
		c.passed = true
	}
	c.mu.Unlock()
	if ready {
		c.b.enteredOnce.Do(func() { close(c.b.entered) })
		<-c.b.release
	}
	return n, err
}

func TestGatewayReadyIsRoutableBeforeCommit(t *testing.T) {
	for _, web := range []bool{true, false} {
		name := "tcp"
		index := 2
		if web {
			name = "websocket"
			index = 1
		}
		t.Run(name, func(t *testing.T) {
			b := &readyBarrier{entered: make(chan struct{}), release: make(chan struct{})}
			g := startGatewayConfigured(t, false, nil, func(i int, l net.Listener) net.Listener {
				if i == index {
					return &readyListener{Listener: l, b: b, websocket: web}
				}
				return l
			})
			defer b.unblock()
			var id string
			var readDelivery func()
			if web {
				c, sid := g.webClientWithID(t, g.mint(t, pb.Transport_TRANSPORT_WEBSOCKET, "web"))
				id = sid
				readDelivery = func() { g.readWS(t, c) }
			} else {
				c, sid := g.tcpClientWithID(t)
				id = sid
				readDelivery = func() {
					if d := readProto(t, c).GetDelivery(); d == nil || d.Event.GetEventId() != "event-1" {
						t.Fatal("missing delivery")
					}
				}
			}
			select {
			case <-b.entered:
			case <-g.ctx.Done():
				t.Fatal("Ready barrier not reached")
			}
			req := request(pb.DeliveryMode_DELIVERY_MODE_BEST_EFFORT)
			req.Targets = []*pb.Target{
				{
					UserId: "test",
					Selector: &pb.Target_SessionId{
						SessionId: id,
					},
				},
			}
			g.outcome(t, g.publish(req), pb.DeliveryStatus_DELIVERY_STATUS_QUEUED, 1)
			b.unblock()
			readDelivery()
		})
	}
}

func TestGatewayServiceTokenBoundary(t *testing.T) {
	g := startGatewayConfigured(t, false, func(c *config.Config) { c.ServiceToken = strings.Repeat("a", security.MaxServiceTokenBytes) }, nil)
	if h, err := g.backend.Health(g.ctx, &pb.HealthRequest{}); err != nil || !h.GetReady() {
		t.Fatal("valid maximum token rejected", err)
	}
	if c, err := client.New(client.Config{Address: g.grpc, Insecure: true, ServiceToken: g.token + "a"}); err == nil {
		c.Close()
		t.Fatal("oversized service token accepted")
	}
}
