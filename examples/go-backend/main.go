package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"time"

	pb "github.com/tomasmaciej/ackrelay/api/gen/notification/v1"
	"github.com/tomasmaciej/ackrelay/pkg/client"
)

func main() {
	if err := run(); err != nil {
		log.Print(err)
		os.Exit(1)
	}
}
func run() error {
	addr := flag.String("addr", "127.0.0.1:50051", "gateway address")
	insecure := flag.Bool("insecure", false, "allow plaintext (development only)")
	user := flag.String("user", "demo", "user ID")
	device := flag.String("device", "", "device ID")
	timeout := flag.Duration("timeout", 10*time.Second, "RPC timeout")
	flag.Parse()
	if flag.NArg() != 1 || *timeout <= 0 {
		return errors.New("usage: go-backend [flags] mint-ws|mint-tcp|publish")
	}
	c, err := client.New(client.Config{Address: *addr, ServiceToken: os.Getenv("GRPC_SERVICE_TOKEN"), Insecure: *insecure})
	if err != nil {
		return err
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	switch flag.Arg(0) {
	case "mint-ws", "mint-tcp":
		tr := pb.Transport_TRANSPORT_WEBSOCKET
		if flag.Arg(0) == "mint-tcp" {
			tr = pb.Transport_TRANSPORT_TCP
		}
		r, err := c.MintTicket(ctx, &pb.MintTicketRequest{UserId: *user, DeviceId: *device, Transport: tr, ClientKind: "example"})
		if err != nil {
			return err
		}
		fmt.Println(r.Ticket)
	case "publish":
		target := &pb.Target{UserId: *user}
		if *device != "" {
			target.Selector = &pb.Target_DeviceId{DeviceId: *device}
		}
		r, err := c.Publish(ctx, &pb.PublishRequest{Event: &pb.Event{EventId: fmt.Sprintf("demo-%d", time.Now().UnixNano()), EventType: "demo.created", PayloadJson: []byte(`{"message":"hello"}`)}, Targets: []*pb.Target{target}, DeliveryMode: pb.DeliveryMode_DELIVERY_MODE_REQUIRE_ACK})
		if err != nil {
			return err
		}
		fmt.Printf("Policy satisfied: %t\n", r.PolicySatisfied)
		for _, d := range r.Deliveries {
			fmt.Printf("Recipient: %s; status: %s; matched: %d; queued: %d; acknowledged session: %s\n", d.Target.GetUserId(), d.Status, d.MatchedConnections, d.QueuedConnections, d.AcknowledgedSessionId)
		}
		if !r.PolicySatisfied {
			return errors.New("delivery policy not satisfied")
		}
	default:
		return errors.New("unknown command")
	}
	return nil
}
