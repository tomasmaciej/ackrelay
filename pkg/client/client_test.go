package client

import (
	"crypto/tls"
	"strings"
	"testing"
)

func TestConfig(t *testing.T) {
	token := strings.Repeat("a", 32)
	for _, c := range []Config{{}, {Address: "localhost:50051", ServiceToken: token, Insecure: true, TLS: &tls.Config{}}, {Address: "localhost:50051", ServiceToken: token, TLS: &tls.Config{InsecureSkipVerify: true}}} {
		if c, e := New(c); e == nil {
			c.Close()
			t.Fatal("accepted invalid config")
		}
	}
	c, e := New(Config{Address: "localhost:50051", ServiceToken: token, Insecure: true})
	if e != nil {
		t.Fatal(e)
	}
	if e = c.Close(); e != nil {
		t.Fatal(e)
	}
}

func TestNew_DefaultTLS(t *testing.T) {
	c, err := New(Config{Address: "localhost:50051", ServiceToken: strings.Repeat("a", 32)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
}

func TestConstructorsTokenLength(t *testing.T) {
	constructors := []struct {
		name      string
		newClient func(Config) (*Client, error)
	}{
		{"New", New},
		{"NewWithLimits", func(c Config) (*Client, error) {
			return NewWithLimits(c, DefaultMessageLimits())
		}},
	}
	for _, constructor := range constructors {
		t.Run(constructor.name, func(t *testing.T) {
			for _, tc := range []struct {
				length int
				valid  bool
			}{{31, false}, {32, true}, {1024, true}, {1025, false}} {
				cfg := Config{Address: "localhost:50051", ServiceToken: strings.Repeat("a", tc.length), Insecure: true}
				c, err := constructor.newClient(cfg)
				if c != nil {
					if closeErr := c.Close(); closeErr != nil {
						t.Errorf("close client: %v", closeErr)
					}
				}
				if (err == nil) != tc.valid || (c != nil) != tc.valid {
					t.Errorf("length %d: unexpected constructor result: client=%t err=%v", tc.length, c != nil, err)
				}
			}
		})
	}
}
