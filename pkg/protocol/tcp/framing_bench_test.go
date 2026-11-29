package tcp

import (
	"bytes"
	"testing"
)

func BenchmarkFrameRoundTrip(b *testing.B) {
	p := make([]byte, 1024)
	var buf bytes.Buffer
	b.ReportAllocs()
	b.SetBytes(int64(len(p)))
	for i := 0; i < b.N; i++ {
		buf.Reset()
		if e := WriteFrame(&buf, p, 128<<10); e != nil {
			b.Fatal(e)
		}
		if _, e := ReadFrame(&buf, 128<<10); e != nil {
			b.Fatal(e)
		}
	}
}
