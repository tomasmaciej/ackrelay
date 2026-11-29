package ack

import (
	"context"
	"fmt"
	"testing"
	"time"
)

func BenchmarkTrackerBeginFinish(b *testing.B) {
	for _, n := range []int{1, 32, 256, 1000, 10000} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			tr, err := NewTracker(DefaultConfig())
			if err != nil {
				b.Fatal(err)
			}
			defer tr.Close()
			ids := make([]string, n)
			for i := range ids {
				ids[i] = fmt.Sprint(i)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				a, err := tr.Begin(context.Background(), fmt.Sprint(i), "event", ids, time.Second)
				if err != nil {
					b.Fatal(err)
				}
				a.Finish()
			}
		})
	}
}
func BenchmarkAttemptSnapshot(b *testing.B) {
	for _, n := range []int{1, 32, 256, 1000, 10000} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			tr, err := NewTracker(DefaultConfig())
			if err != nil {
				b.Fatal(err)
			}
			defer tr.Close()
			ids := make([]string, n)
			for i := range ids {
				ids[i] = fmt.Sprint(i)
			}
			a, err := tr.Begin(context.Background(), "delivery", "event", ids, 30*time.Second)
			if err != nil {
				b.Fatal(err)
			}
			defer a.Finish()
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				a.Snapshot()
			}
		})
	}
}

// Measures fresh acknowledgements, rather than duplicate ACKs to one candidate.
func BenchmarkTrackerAck(b *testing.B) {
	tr, err := NewTracker(DefaultConfig())
	if err != nil {
		b.Fatal(err)
	}
	defer tr.Close()
	const batch = 256
	ids := make([]string, batch)
	for i := range ids {
		ids[i] = fmt.Sprint(i)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; {
		b.StopTimer()
		a, err := tr.Begin(context.Background(), fmt.Sprint(i), "event", ids, 30*time.Second)
		if err != nil {
			b.Fatal(err)
		}
		for _, id := range ids {
			a.ConfirmEnqueue(id, true)
		}
		a.Seal()
		b.StartTimer()
		for j := 0; j < batch && i < b.N; j++ {
			if !tr.Ack(ackFor(a, ids[j])) {
				b.Fatal("ACK rejected")
			}
			i++
		}
		b.StopTimer()
		a.Finish()
		b.StartTimer()
	}
}

func BenchmarkAttemptSnapshotInto(b *testing.B) {
	for _, n := range []int{1, 32, 256, 1000, 10000} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			tr, err := NewTracker(DefaultConfig())
			if err != nil {
				b.Fatal(err)
			}
			defer tr.Close()
			ids := make([]string, n)
			for i := range ids {
				ids[i] = fmt.Sprint(i)
			}
			a, err := tr.Begin(context.Background(), "delivery", "event", ids, 30*time.Second)
			if err != nil {
				b.Fatal(err)
			}
			defer a.Finish()
			dst := make(map[string]SessionResult, n)
			a.SnapshotInto(dst)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				a.SnapshotInto(dst)
			}
		})
	}
}
