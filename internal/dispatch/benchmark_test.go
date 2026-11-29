package dispatch

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/tomasmaciej/ackrelay/internal/ack"
	"github.com/tomasmaciej/ackrelay/internal/domain"
	"github.com/tomasmaciej/ackrelay/internal/registry"
	"github.com/tomasmaciej/ackrelay/internal/session"
)

// A synchronous, in-memory peer isolates dispatch and tracker costs from queue
// allocation, network I/O, and scheduling delays in transport writers.
type benchmarkSession struct {
	*session.Session
	tracker *ack.Tracker
	id      string
}

func (s *benchmarkSession) Enqueue(d domain.Delivery) bool {
	if d.AckRequired {
		return s.tracker.Ack(domain.Acknowledgement{DeliveryID: d.ID, EventID: d.Event.ID, SessionID: s.id})
	}
	return true
}

func benchmarkService(b *testing.B, n int) (*PublishService, domain.PublishRequest) {
	b.Helper()
	tr, err := ack.NewTracker(ack.DefaultConfig())
	if err != nil {
		b.Fatal(err)
	}
	cfg := registry.DefaultConfig()
	cfg.MaxPerUser = n
	cfg.ReplaceDevice = false
	r, err := registry.New(cfg, tr, nil)
	if err != nil {
		b.Fatal(err)
	}
	s, err := NewPublishService(r, tr, DefaultConfig(), nil)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() {
		s.Close()
		r.CloseAll()
		tr.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := r.Wait(ctx); err != nil {
			b.Error(err)
		}
		if err := s.Wait(ctx); err != nil {
			b.Error(err)
		}
	})
	scfg := session.DefaultConfig()
	scfg.QueueSize = 1
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("session-%05d", i)
		info := domain.SessionInfo{ID: id, UserID: "u", DeviceID: fmt.Sprintf("device-%d", i%8), Transport: domain.TransportTCP}
		sess, err := session.New(info, scfg)
		if err != nil {
			b.Fatal(err)
		}
		if err := r.Register(&benchmarkSession{Session: sess, tracker: tr, id: id}); err != nil {
			b.Fatal(err)
		}
	}
	req := request(domain.DeliveryModeRequireAck)
	req.Event.PayloadJSON = []byte(`"` + strings.Repeat("a", 256) + `"`)
	return s, req
}
func overlapping(req domain.PublishRequest) domain.PublishRequest {
	for i := 0; i < 8; i++ {
		req.Targets = append(req.Targets, domain.Target{UserID: "u", DeviceID: fmt.Sprintf("device-%d", i)})
	}
	return req
}

func BenchmarkResolveTargets(b *testing.B) {
	for _, n := range []int{32, 256, 1000} {
		for _, overlap := range []bool{false, true} {
			name := "single"
			if overlap {
				name = "overlap"
			}
			b.Run(fmt.Sprintf("%s/%d", name, n), func(b *testing.B) {
				s, req := benchmarkService(b, n)
				if overlap {
					req = overlapping(req)
				}
				ctx := context.Background()
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					if _, err := s.resolve(ctx, req.Targets); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}

func BenchmarkEvaluateResults(b *testing.B) {
	for _, n := range []int{32, 256, 1000} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			s, req := benchmarkService(b, n)
			req = overlapping(req)
			r, err := s.resolve(context.Background(), req.Targets)
			if err != nil {
				b.Fatal(err)
			}
			states := make(map[string]ack.SessionResult, n)
			for i := range r.candidates {
				r.candidates[i].queued = true
				states[r.candidates[i].id] = ack.SessionResult{Queued: true, Acknowledged: true}
			}
			out := make([]domain.RecipientDelivery, len(req.Targets))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if evaluateInto(out, req, r, states, false) {
					b.Fatal("unexpected pending target")
				}
			}
		})
	}
}

func BenchmarkPublishBestEffort(b *testing.B) { benchmarkPublish(b, domain.DeliveryModeBestEffort) }
func BenchmarkPublishRequireAck(b *testing.B) { benchmarkPublish(b, domain.DeliveryModeRequireAck) }
func benchmarkPublish(b *testing.B, mode domain.DeliveryMode) {
	for _, n := range []int{32, 256, 1000} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			s, req := benchmarkService(b, n)
			req = overlapping(req)
			req.Mode = mode
			ctx := context.Background()
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				result, err := s.Publish(ctx, req)
				if err != nil || !result.PolicySatisfied {
					b.Fatal(result, err)
				}
			}
		})
	}
}
