package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"time"

	pb "github.com/tomasmaciej/ackrelay/api/gen/notification/v1"
	frame "github.com/tomasmaciej/ackrelay/pkg/protocol/tcp"
	"google.golang.org/protobuf/proto"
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
	ca := flag.String("ca", "", "additional trusted CA PEM file")
	maxFrameBytes := flag.Uint("max-frame-bytes", uint(frame.DefaultMaxFrameBytes), "maximum frame payload size")
	flag.Parse()
	if *maxFrameBytes == 0 || uint64(*maxFrameBytes) > uint64(^uint32(0)) {
		return errors.New("invalid max-frame-bytes")
	}
	limit := uint32(*maxFrameBytes)
	ticket := os.Getenv("ACKRELAY_TICKET")
	if ticket == "" {
		return errors.New("set ACKRELAY_TICKET")
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	var c net.Conn
	var err error
	if *insecure {
		if *ca != "" {
			return errors.New("CA conflicts with plaintext")
		}
		c, err = dialer.Dial("tcp", *addr)
	} else {
		tc := &tls.Config{MinVersion: tls.VersionTLS13}
		if *ca != "" {
			roots, e := x509.SystemCertPool()
			if e != nil {
				return e
			}
			b, e := os.ReadFile(*ca)
			if e != nil {
				return e
			}
			if !roots.AppendCertsFromPEM(b) {
				return errors.New("invalid CA PEM")
			}
			tc.RootCAs = roots
		}
		c, err = tls.DialWithDialer(dialer, "tcp", *addr, tc)
	}
	if err != nil {
		return err
	}
	defer c.Close()
	send := func(m proto.Message) error {
		if e := c.SetWriteDeadline(time.Now().Add(5 * time.Second)); e != nil {
			return e
		}
		return frame.WriteMessage(c, m, limit)
	}
	if err = send(&pb.ClientHello{ProtocolVersion: frame.ProtocolVersion, Ticket: ticket}); err != nil {
		return err
	}
	ready := false
	for {
		timeout := 60 * time.Second
		if !ready {
			timeout = 5 * time.Second
		}
		if err = c.SetReadDeadline(time.Now().Add(timeout)); err != nil {
			return err
		}
		var f pb.ServerFrame
		if e := frame.ReadMessage(c, &f, limit); e != nil {
			return e
		}
		if !ready {
			r := f.GetReady()
			if r == nil || r.ProtocolVersion != frame.ProtocolVersion || r.SessionId == "" {
				return errors.New("invalid Ready")
			}
			ready = true
			fmt.Println("ready", r.SessionId)
			continue
		}
		switch v := f.Body.(type) {
		case *pb.ServerFrame_Ping:
			if v.Ping == nil {
				return errors.New("invalid ping")
			}
			err = send(&pb.ClientFrame{Body: &pb.ClientFrame_Pong{Pong: &pb.Pong{Nonce: v.Ping.Nonce}}})
		case *pb.ServerFrame_Delivery:
			d := v.Delivery
			if d == nil || d.DeliveryId == "" {
				return errors.New("invalid delivery")
			}
			if err = handleEvent(d.Event); err != nil {
				return err
			}
			if d.AckRequired {
				err = send(&pb.ClientFrame{Body: &pb.ClientFrame_Ack{Ack: &pb.Ack{DeliveryId: d.DeliveryId, EventId: d.Event.EventId}}})
			}
		default:
			return errors.New("unexpected server frame")
		}
		if err != nil {
			return err
		}
	}
}

// Replace this demonstration with durable or idempotent application processing before acknowledging.
func handleEvent(event *pb.Event) error {
	if event == nil || event.EventId == "" || event.EventType == "" {
		return errors.New("invalid event")
	}
	_, err := fmt.Println(event.EventId, string(event.PayloadJson))
	return err
}
