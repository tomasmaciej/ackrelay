package dispatch

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/tomasmaciej/ackrelay/internal/ack"
	"github.com/tomasmaciej/ackrelay/internal/domain"
	"github.com/tomasmaciej/ackrelay/internal/registry"
	"github.com/tomasmaciej/ackrelay/internal/session"
)

func setup(t *testing.T, cfg PublishConfig) (*PublishService, *ack.Tracker, *registry.Registry) {
	t.Helper()
	return setupWithAckConfig(t, cfg, ack.DefaultConfig())
}

func setupWithAckConfig(t *testing.T, cfg PublishConfig, ackCfg ack.Config) (*PublishService, *ack.Tracker, *registry.Registry) {
	t.Helper()
	a, e := ack.NewTracker(ackCfg)
	if e != nil {
		t.Fatal(e)
	}
	r, e := registry.New(registry.DefaultConfig(), a, nil)
	if e != nil {
		t.Fatal(e)
	}
	s, e := NewPublishService(r, a, cfg, nil)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		s.Close()
		r.CloseAll()
		a.Close()
		ctx, c := context.WithTimeout(context.Background(), time.Second)
		defer c()
		if e := r.Wait(ctx); e != nil {
			t.Error(e)
		}
		if e := s.Wait(ctx); e != nil {
			t.Error(e)
		}
	})
	return s, a, r
}
func add(t *testing.T, r *registry.Registry, id, device string) *session.Session {
	t.Helper()
	s, e := session.New(domain.SessionInfo{ID: id, UserID: "u", DeviceID: device, Transport: domain.TransportTCP, ConnectedAt: time.Now()}, session.DefaultConfig())
	if e != nil {
		t.Fatal(e)
	}
	if e = r.Register(s); e != nil {
		t.Fatal(e)
	}
	return s
}
func request(mode domain.DeliveryMode) domain.PublishRequest {
	return domain.PublishRequest{Event: domain.Event{ID: "evt", Type: "test", PayloadJSON: []byte(`{}`)}, Targets: []domain.Target{{UserID: "u"}}, Mode: mode}
}
func next(t *testing.T, s *session.Session) domain.Delivery {
	t.Helper()
	ctx, c := context.WithTimeout(context.Background(), time.Second)
	defer c()
	d, e := s.Next(ctx)
	if e != nil {
		t.Fatal(e)
	}
	return d
}

type outcome struct {
	r domain.PublishResult
	e error
}

func async(s *PublishService, ctx context.Context, req domain.PublishRequest) <-chan outcome {
	ch := make(chan outcome, 1)
	go func() { r, e := s.Publish(ctx, req); ch <- outcome{r, e} }()
	return ch
}
func await(t *testing.T, ch <-chan outcome) outcome {
	t.Helper()
	select {
	case o := <-ch:
		return o
	case <-time.After(2 * time.Second):
		t.Fatal("publish stuck")
		return outcome{}
	}
}
func TestBestEffort(t *testing.T) {
	s, _, r := setup(t, DefaultConfig())
	x := add(t, r, "s", "d")
	req := request(domain.DeliveryModeBestEffort)
	req.Targets = append(req.Targets, domain.Target{UserID: "u", DeviceID: "d"}, domain.Target{UserID: "offline"})
	out, e := s.Publish(context.Background(), req)
	if e != nil || !out.PolicySatisfied || out.Deliveries[2].Status != domain.DeliveryStatusOffline {
		t.Fatalf("%+v %v", out, e)
	}
	for _, d := range out.Deliveries[:2] {
		if d.QueuedConnections != 1 || d.Status != domain.DeliveryStatusQueued {
			t.Fatal(d)
		}
	}
	d := next(t, x)
	if d.AckRequired || d.ID == "" {
		t.Fatal(d)
	}
	if n, _ := x.Pending(); n != 0 {
		t.Fatal("duplicate enqueue")
	}
}
func TestRequireAckOverlap(t *testing.T) {
	s, a, r := setup(t, DefaultConfig())
	x := add(t, r, "s", "d")
	req := request(domain.DeliveryModeRequireAck)
	req.Targets = append(req.Targets, domain.Target{UserID: "u", SessionID: "s"})
	ch := async(s, context.Background(), req)
	d := next(t, x)
	if !d.AckRequired || a.Ack(domain.Acknowledgement{DeliveryID: d.ID, EventID: d.Event.ID, SessionID: "wrong"}) {
		t.Fatal("bad ack")
	}
	if !a.Ack(domain.Acknowledgement{DeliveryID: d.ID, EventID: d.Event.ID, SessionID: "s"}) {
		t.Fatal("valid ack rejected")
	}
	o := await(t, ch)
	if o.e != nil || !o.r.PolicySatisfied {
		t.Fatal(o)
	}
	for _, v := range o.r.Deliveries {
		if v.Status != domain.DeliveryStatusAcknowledged || v.AcknowledgedSessionID != "s" {
			t.Fatal(v)
		}
	}
}
func TestTimeoutDisconnectCancel(t *testing.T) {
	for _, kind := range []string{"timeout", "disconnect", "cancel", "shutdown"} {
		t.Run(kind, func(t *testing.T) {
			s, a, r := setup(t, DefaultConfig())
			x := add(t, r, "s", "")
			req := request(domain.DeliveryModeRequireAck)
			if kind == "timeout" {
				req.AckTimeout = 100 * time.Millisecond
			}
			ctx, c := context.WithCancel(context.Background())
			defer c()
			ch := async(s, ctx, req)
			next(t, x)
			switch kind {
			case "disconnect":
				x.Close(domain.CloseNormal)
			case "cancel":
				c()
			case "shutdown":
				a.Close()
			}
			o := await(t, ch)
			switch kind {
			case "cancel":
				if !errors.Is(o.e, context.Canceled) {
					t.Fatal(o)
				}
			case "shutdown":
				if !errors.Is(o.e, domain.ErrShuttingDown) {
					t.Fatal(o)
				}
			default:
				want := domain.DeliveryStatusAckTimeout
				if kind == "disconnect" {
					want = domain.DeliveryStatusDisconnected
				}
				if o.e != nil || o.r.PolicySatisfied || o.r.Deliveries[0].Status != want {
					t.Fatal(o)
				}
			}
		})
	}
}
func TestAdmissionAndAdmin(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxConcurrentPublishes = 1
	s, tracker, r := setup(t, cfg)
	x := add(t, r, "s", "")
	ch := async(s, context.Background(), request(domain.DeliveryModeRequireAck))
	delivery := next(t, x)
	if _, e := s.Publish(context.Background(), request(domain.DeliveryModeBestEffort)); !errors.Is(e, domain.ErrCapacity) {
		t.Fatal(e)
	}
	p, e := s.Presence(domain.PresenceRequest{Target: domain.Target{UserID: "u"}})
	if e != nil || len(p.Sessions) != 1 {
		t.Fatal(p, e)
	}
	s.Close()
	if _, e = s.Publish(context.Background(), request(domain.DeliveryModeBestEffort)); !errors.Is(e, domain.ErrShuttingDown) {
		t.Fatal(e)
	}
	d, e := s.Disconnect(domain.Target{UserID: "u"})
	if !errors.Is(e, domain.ErrShuttingDown) || d.ClosingConnections != 0 {
		t.Fatal(d, e)
	}
	if !tracker.Ack(domain.Acknowledgement{DeliveryID: delivery.ID, EventID: delivery.Event.ID, SessionID: x.Info().ID}) {
		t.Fatal("drain rejected ACK")
	}
	if o := await(t, ch); o.e != nil || !o.r.PolicySatisfied {
		t.Fatal(o)
	}
	if e = s.Wait(context.Background()); e != nil {
		t.Fatal(e)
	}
}
func TestCapacityBeforeEnqueue(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxCandidates = 1
	s, _, r := setup(t, cfg)
	x := add(t, r, "s1", "")
	y := add(t, r, "s2", "")
	if _, e := s.Publish(context.Background(), request(domain.DeliveryModeBestEffort)); !errors.Is(e, domain.ErrCapacity) {
		t.Fatal(e)
	}
	for _, v := range []*session.Session{x, y} {
		if n, _ := v.Pending(); n != 0 {
			t.Fatal("partial enqueue")
		}
	}
}
func TestRejectedAndOffline(t *testing.T) {
	s, _, r := setup(t, DefaultConfig())
	req := request(domain.DeliveryModeRequireAck)
	o, e := s.Publish(context.Background(), req)
	if e != nil || o.PolicySatisfied || o.Deliveries[0].Status != domain.DeliveryStatusOffline {
		t.Fatal(o, e)
	}
	x := add(t, r, "s", "")
	for i := 0; i < session.DefaultConfig().QueueSize; i++ {
		if !x.Enqueue(domain.Delivery{ID: "x", Event: req.Event}) {
			t.Fatal("fill")
		}
	}
	o, e = s.Publish(context.Background(), req)
	if e != nil || o.PolicySatisfied || o.Deliveries[0].Status != domain.DeliveryStatusRejected {
		t.Fatal(o, e)
	}
}

func TestIndependentAttempts(t *testing.T) {
	s, a, r := setup(t, DefaultConfig())
	x := add(t, r, "s", "")
	req := request(domain.DeliveryModeRequireAck)
	first := async(s, context.Background(), req)
	d1 := next(t, x)
	second := async(s, context.Background(), req)
	d2 := next(t, x)
	if d1.ID == d2.ID {
		t.Fatal("delivery ID reused")
	}
	if !a.Ack(domain.Acknowledgement{DeliveryID: d1.ID, EventID: d1.Event.ID, SessionID: "s"}) {
		t.Fatal("ack first")
	}
	if o := await(t, first); o.e != nil || !o.r.PolicySatisfied {
		t.Fatal(o)
	}
	select {
	case o := <-second:
		t.Fatalf("second completed prematurely: %+v", o)
	default:
	}
	if !a.Ack(domain.Acknowledgement{DeliveryID: d2.ID, EventID: d2.Event.ID, SessionID: "s"}) {
		t.Fatal("ack second")
	}
	if o := await(t, second); o.e != nil || !o.r.PolicySatisfied {
		t.Fatal(o)
	}
}

// A controlled test double deliberately delays the return from Enqueue so the
// ACK deadline falls between accepting the delivery and reporting that result.
type delayedEnqueueSession struct {
	*session.Session
	onEnqueue func(domain.Delivery) bool
}

func (s *delayedEnqueueSession) Enqueue(d domain.Delivery) bool { return s.onEnqueue(d) }

func TestPublish_PreservesEarlyAckAcrossEnqueueDeadline(t *testing.T) {
	s, tr, r := setup(t, DefaultConfig())
	cfg := session.DefaultConfig()
	base, err := session.New(domain.SessionInfo{ID: "a", UserID: "u", Transport: domain.TransportTCP}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	type accepted struct {
		d  domain.Delivery
		ok bool
	}
	early := make(chan accepted, 1)
	release := make(chan struct{})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	x := &delayedEnqueueSession{Session: base, onEnqueue: func(d domain.Delivery) bool {
		ok := base.Enqueue(d)
		acked := tr.Ack(domain.Acknowledgement{DeliveryID: d.ID, EventID: d.Event.ID, SessionID: "a"})
		early <- accepted{d, ok && acked}
		<-release
		return ok
	}}
	if err := r.Register(x); err != nil {
		t.Fatal(err)
	}
	later := add(t, r, "z", "")
	req := request(domain.DeliveryModeRequireAck)
	req.AckTimeout = 200 * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ch := async(s, ctx, req)
	var a accepted
	select {
	case a = <-early:
	case <-ctx.Done():
		t.Fatal("enqueue did not start")
	}
	if !a.ok {
		t.Fatal("delivery or early ACK rejected")
	}
	timer := time.NewTimer(req.AckTimeout)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if tr.Ack(domain.Acknowledgement{DeliveryID: a.d.ID, EventID: a.d.Event.ID, SessionID: "a"}) {
		t.Fatal("late ACK accepted")
	}
	close(release)
	o := await(t, ch)
	if o.e != nil || !o.r.PolicySatisfied || len(o.r.Deliveries) != 1 {
		t.Fatal(o)
	}
	d := o.r.Deliveries[0]
	if d.MatchedConnections != 2 || d.QueuedConnections != 1 || d.AcknowledgedSessionID != "a" {
		t.Fatal(d)
	}
	if n, _ := later.Pending(); n != 0 {
		t.Fatal("enqueue started after deadline")
	}
	if st := tr.Stats(); st.ActiveAttempts != 0 || st.PendingSessions != 0 {
		t.Fatal(st)
	}
}

func TestPublish_TrackerCapacityBeforeEnqueue(t *testing.T) {
	cfg := ack.DefaultConfig()
	cfg.MaxAttempts = 1
	s, tr, r := setupWithAckConfig(t, DefaultConfig(), cfg)
	x := add(t, r, "s", "")
	a, err := tr.Begin(context.Background(), "reserved", "event", []string{"s"}, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Finish()
	if _, err := s.Publish(context.Background(), request(domain.DeliveryModeRequireAck)); !errors.Is(err, domain.ErrCapacity) {
		t.Fatal(err)
	}
	if n, _ := x.Pending(); n != 0 {
		t.Fatal("partial enqueue")
	}
}

func TestPublish_OverlappingTargetsNeedDistinctAcknowledgements(t *testing.T) {
	s, tr, r := setup(t, DefaultConfig())
	first := add(t, r, "a", "desktop")
	second := add(t, r, "z", "mobile")
	req := request(domain.DeliveryModeRequireAck)
	req.Targets = append(req.Targets, domain.Target{UserID: "u", DeviceID: "mobile"})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	ch := async(s, ctx, req)
	d1, d2 := next(t, first), next(t, second)
	if d1.ID == d2.ID {
		t.Fatal("sessions share an ACK receipt")
	}
	if tr.Ack(domain.Acknowledgement{DeliveryID: d1.ID, EventID: d1.Event.ID, SessionID: "z"}) {
		t.Fatal("cross-session ACK accepted")
	}
	if !tr.Ack(domain.Acknowledgement{DeliveryID: d1.ID, EventID: d1.Event.ID, SessionID: "a"}) {
		t.Fatal("first ACK rejected")
	}
	select {
	case o := <-ch:
		t.Fatalf("publication ended before mobile ACK: %+v", o)
	default:
	}
	if !tr.Ack(domain.Acknowledgement{DeliveryID: d2.ID, EventID: d2.Event.ID, SessionID: "z"}) {
		t.Fatal("second ACK rejected")
	}
	o := await(t, ch)
	if o.e != nil || !o.r.PolicySatisfied || len(o.r.Deliveries) != 2 {
		t.Fatal(o)
	}
	if o.r.Deliveries[0].AcknowledgedSessionID != "a" || o.r.Deliveries[1].AcknowledgedSessionID != "z" {
		t.Fatal(o.r)
	}
	if n, _ := second.Pending(); n != 0 {
		t.Fatal("duplicate enqueue")
	}
}

func TestPublish_SessionOwnsQueuedPayload(t *testing.T) {
	s, _, r := setup(t, DefaultConfig())
	x := add(t, r, "s", "")
	req := request(domain.DeliveryModeBestEffort)
	req.Event.PayloadJSON = []byte(`{"value":1}`)
	if _, err := s.Publish(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	req.Event.PayloadJSON[len(req.Event.PayloadJSON)-2] = '9'
	if got := string(next(t, x).Event.PayloadJSON); got != `{"value":1}` {
		t.Fatal(got)
	}
}
