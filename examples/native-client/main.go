package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	pb "github.com/tomasmaciej/ackrelay/api/gen/notification/v1"
	frame "github.com/tomasmaciej/ackrelay/pkg/protocol/tcp"
	"github.com/tomasmaciej/ackrelay/pkg/tcpclient"
)

func main() {
	if err := run(); err != nil {
		log.Print(err)
		os.Exit(1)
	}
}

func run() error {
	addr := flag.String("addr", "127.0.0.1:9000", "gateway address")
	insecure := flag.Bool("insecure", false, "allow plaintext (development only)")
	ca := flag.String("ca", "", "trusted CA PEM file for TLS verification")
	maxFrameBytes := flag.Uint("max-frame-bytes", uint(frame.DefaultMaxFrameBytes), "maximum frame payload size")
	flag.Parse()
	if *maxFrameBytes == 0 || uint64(*maxFrameBytes) > uint64(^uint32(0)) {
		return errors.New("invalid max-frame-bytes")
	}
	ticket := os.Getenv("ACKRELAY_TICKET")
	if ticket == "" {
		return errors.New("set ACKRELAY_TICKET")
	}

	opts := []tcpclient.Option{
		tcpclient.WithMaxFrameBytes(uint32(*maxFrameBytes)),
		tcpclient.WithOnConnect(func(sessionID string) {
			fmt.Println("ready", sessionID)
		}),
	}
	if *insecure {
		if *ca != "" {
			return errors.New("CA conflicts with plaintext")
		}
		opts = append(opts, tcpclient.WithInsecure())
	} else if *ca != "" {
		opts = append(opts, tcpclient.WithRootCA(*ca))
	}

	// Single-use ticket from environment; production services should fetch a
	// fresh ticket from their backend on each call and enable WithDefaultReconnect().
	cl, err := tcpclient.New(*addr, func(context.Context) (string, error) {
		return ticket, nil
	}, opts...)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	err = cl.Run(ctx, func(ctx context.Context, sess *tcpclient.Session, d *pb.Delivery) error {
		if err := handleEvent(d.GetEvent()); err != nil {
			return err
		}
		return sess.AckDelivery(ctx, d)
	})
	if errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}

// Replace this demonstration with durable or idempotent application processing before acknowledging.
func handleEvent(event *pb.Event) error {
	if event == nil || event.EventId == "" || event.EventType == "" {
		return errors.New("invalid event")
	}
	_, err := fmt.Println(event.EventId, string(event.PayloadJson))
	return err
}
