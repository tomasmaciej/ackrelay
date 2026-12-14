package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

const maxConfigBytes = 1 << 20

type valueKind byte

const (
	stringValue valueKind = iota
	integerValue
	booleanValue
	originsValue
	keysValue
	tokensValue
)

type fileValue struct {
	kind valueKind
	text string
	list []string
}

// LoadFile applies defaults, an optional JSON file, then environment overrides.
// Relative paths (including TLS paths) are interpreted from the working directory.
func LoadFile(path string) (Config, error) {
	if path == "" {
		return Parse(os.LookupEnv)
	}
	f, err := os.Open(path)
	if err != nil {
		return Config{}, fmt.Errorf("open configuration: %w", err)
	}
	defer f.Close()
	return parseFile(f, os.LookupEnv)
}

func parseFile(r io.Reader, lookup func(string) (string, bool)) (Config, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxConfigBytes+1))
	if err != nil {
		return Config{}, fmt.Errorf("read configuration: %w", err)
	}
	if len(data) > maxConfigBytes {
		return Config{}, fmt.Errorf("configuration exceeds size limit")
	}
	if !utf8.Valid(data) {
		return Config{}, fmt.Errorf("configuration file: invalid UTF-8")
	}
	root, err := object(data)
	if err != nil {
		return Config{}, err
	}
	fields := make(map[string]fileValue)
	sections := map[string]string{"grpc": "GRPC", "http": "HTTP", "tcp": "TCP", "websocket": "WS", "ticket": "TICKET", "ack": "ACK", "registry": "REGISTRY", "publish": "PUBLISH", "ingress": "INGRESS"}
	add := func(key string, raw json.RawMessage) error {
		if _, ok := fields[key]; ok {
			return fmt.Errorf("configuration file: duplicate field %s", key)
		}
		v, err := decodeValue(key, raw)
		if err != nil {
			return err
		}
		fields[key] = v
		return nil
	}
	for name, raw := range root {
		if prefix, ok := sections[name]; ok {
			section, err := object(raw)
			if err != nil {
				return Config{}, fmt.Errorf("configuration file: invalid section %s", name)
			}
			for field, value := range section {
				if !validField(field) {
					return Config{}, fmt.Errorf("configuration file: invalid field name")
				}
				if err := add(prefix+"_"+strings.ToUpper(field), value); err != nil {
					return Config{}, err
				}
			}
		} else {
			switch name {
			case "admin_addr", "metrics_enabled", "shutdown_timeout", "log_level", "egress_budget_bytes", "egress_ring_budget_bytes":
			default:
				return Config{}, fmt.Errorf("configuration file: unknown root field")
			}
			if err := add(strings.ToUpper(name), raw); err != nil {
				return Config{}, err
			}
		}
	}
	return parseSources(lookup, fields)
}

func validField(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_') {
			return false
		}
	}
	return true
}

// Decode objects explicitly so duplicate keys cannot silently override settings.
func object(data []byte) (map[string]json.RawMessage, error) {
	d := json.NewDecoder(bytes.NewReader(data))
	t, err := d.Token()
	if err != nil || t != json.Delim('{') {
		return nil, fmt.Errorf("configuration file: expected JSON object")
	}
	out := make(map[string]json.RawMessage)
	for d.More() {
		t, err := d.Token()
		if err != nil {
			return nil, fmt.Errorf("configuration file: invalid object")
		}
		key, ok := t.(string)
		if !ok {
			return nil, fmt.Errorf("configuration file: invalid key")
		}
		if _, ok := out[key]; ok {
			return nil, fmt.Errorf("configuration file: duplicate key")
		}
		var raw json.RawMessage
		if d.Decode(&raw) != nil {
			return nil, fmt.Errorf("configuration file: invalid value")
		}
		out[key] = raw
	}
	if _, err := d.Token(); err != nil {
		return nil, fmt.Errorf("configuration file: incomplete object")
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, fmt.Errorf("configuration file: trailing data")
	}
	return out, nil
}

func decodeValue(key string, raw json.RawMessage) (fileValue, error) {
	bad := func() (fileValue, error) {
		return fileValue{}, fmt.Errorf("configuration file: invalid value for %s", key)
	}
	if key == "WS_ORIGINS" {
		var origins []string
		if len(raw) == 0 || raw[0] != '[' || json.Unmarshal(raw, &origins) != nil {
			return bad()
		}
		for _, o := range origins {
			if o == "" || strings.ContainsAny(o, ", \t\r\n") {
				return bad()
			}
		}
		return fileValue{kind: originsValue, text: strings.Join(origins, ",")}, nil
	}
	if key == "GRPC_SERVICE_TOKENS" {
		var tokens []string
		if len(raw) == 0 || raw[0] != '[' || json.Unmarshal(raw, &tokens) != nil {
			return bad()
		}
		for _, tok := range tokens {
			if tok == "" || strings.IndexFunc(tok, unicode.IsSpace) >= 0 {
				return bad()
			}
		}
		return fileValue{kind: tokensValue, list: tokens}, nil
	}
	if key == "TICKET_KEYS" {
		keys, err := object(raw)
		if err != nil {
			return bad()
		}
		ids := make([]string, 0, len(keys))
		for id := range keys {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		entries := make([]string, 0, len(ids))
		for _, id := range ids {
			var v string
			b := keys[id]
			if len(b) == 0 || b[0] != '"' || json.Unmarshal(b, &v) != nil || strings.ContainsAny(id, ",:") || strings.Contains(v, ",") {
				return bad()
			}
			entries = append(entries, id+":"+v)
		}
		return fileValue{kind: keysValue, text: strings.Join(entries, ",")}, nil
	}
	if len(raw) == 0 {
		return bad()
	}
	switch raw[0] {
	case '"':
		var v string
		if json.Unmarshal(raw, &v) != nil {
			return bad()
		}
		return fileValue{kind: stringValue, text: v}, nil
	case 't', 'f':
		return fileValue{kind: booleanValue, text: string(raw)}, nil
	case '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
		return fileValue{kind: integerValue, text: string(raw)}, nil
	default:
		return bad()
	}
}
