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

func BenchmarkRealQueueFanout64KiB(b *testing.B) {
	for _, n := range []int{32, 256, 1000} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			tr, err := ack.NewTracker(ack.DefaultConfig())
			if err != nil {
				b.Fatal(err)
			}
			rc := registry.DefaultConfig()
			rc.MaxPerUser = n
			rc.ReplaceDevice = false
			reg, err := registry.New(rc, tr, nil)
			if err != nil {
				b.Fatal(err)
			}
			svc, err := NewPublishService(reg, tr, DefaultConfig(), nil)
			if err != nil {
				b.Fatal(err)
			}
			budget, _ := session.NewBudget(512 << 20)
			b.Cleanup(func() {
				svc.Close()
				reg.CloseAll()
				tr.Close()
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				defer cancel()
				if err := reg.Wait(ctx); err != nil {
					b.Error(err)
				}
				if budget.Stats().UsedBytes != 0 {
					b.Error(budget.Stats())
				}
			})
			peers := make([]*session.Session, n)
			sc := session.DefaultConfig()
			sc.QueueSize = 1
			sc.Budget = budget
			for i := range peers {
				s, err := session.New(domain.SessionInfo{ID: fmt.Sprintf("s%05d", i), UserID: "u", Transport: domain.TransportTCP}, sc)
				if err != nil {
					b.Fatal(err)
				}
				if err := reg.Register(s); err != nil {
					b.Fatal(err)
				}
				peers[i] = s
			}
			req := request(domain.DeliveryModeBestEffort)
			req.Event.PayloadJSON = []byte(`"` + strings.Repeat("a", 65534) + `"`)
			ctx := context.Background()
			consume := func(d domain.Delivery) error {
				if d.PayloadLen() != 65536 {
					b.Fatal("payload size")
				}
				return nil
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				r, err := svc.Publish(ctx, req)
				if err != nil || len(r.Deliveries) != 1 || r.Deliveries[0].QueuedConnections != uint32(n) {
					b.Fatal(r, err)
				}
				for _, s := range peers {
					if err := s.Consume(ctx, consume); err != nil {
						b.Fatal(err)
					}
				}
			}
		})
	}
}
