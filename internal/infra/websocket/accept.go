package websocket

import (
	"bufio"
	"net"
	"net/http"

	ws "github.com/coder/websocket"
)

// Accept upgrades the connection and retains its socket for close deadlines.
func Accept(w http.ResponseWriter, r *http.Request, opts *ws.AcceptOptions, maxMessageBytes int64) (*Wire, error) {
	if err := validateReadLimit(maxMessageBytes); err != nil {
		http.Error(w, "invalid WebSocket configuration", http.StatusInternalServerError)
		return nil, err
	}
	capture := &socketWriter{ResponseWriter: w}
	conn, err := ws.Accept(capture, r, opts)
	if err != nil {
		if capture.conn != nil {
			_ = capture.conn.Close()
		}
		return nil, err
	}
	wire, err := NewWire(conn, maxMessageBytes)
	if err != nil {
		_ = conn.CloseNow()
		return nil, err
	}
	wire.raw = capture.conn
	return wire, nil
}

type socketWriter struct {
	http.ResponseWriter
	conn net.Conn
}

func (w *socketWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, rw, err := http.NewResponseController(w.ResponseWriter).Hijack()
	if err == nil {
		w.conn = conn
	}
	return conn, rw, err
}
