package config

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/tomasmaciej/ackrelay/internal/security"
	"github.com/tomasmaciej/ackrelay/internal/security/ticket"
)

const maxSecretFileBytes = 64 << 10

func readSecretFile(path, name string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("%s: open file: %w", name, err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxSecretFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%s: read file: %w", name, err)
	}
	if len(data) > maxSecretFileBytes {
		return nil, fmt.Errorf("%s: file exceeds size limit", name)
	}
	if !utf8.Valid(data) {
		return nil, fmt.Errorf("%s: invalid UTF-8", name)
	}
	return data, nil
}

// loadServiceTokensFile loads 1..MaxServiceTokens tokens, one per non-empty line.
func loadServiceTokensFile(path string) ([]string, error) {
	data, err := readSecretFile(path, "GRPC_SERVICE_TOKEN_FILE")
	if err != nil {
		return nil, err
	}
	var tokens []string
	for _, rawLine := range strings.Split(string(data), "\n") {
		line := strings.TrimSuffix(rawLine, "\r")
		if line == "" {
			continue
		}
		tokens = append(tokens, line)
	}
	if err := security.ValidateServiceTokens(tokens); err != nil {
		return nil, fmt.Errorf("GRPC_SERVICE_TOKEN_FILE: %w", err)
	}
	return tokens, nil
}

// loadTicketKeysFile loads an atomic {"active_key":"...","keys":{"id":"base64"}} JSON file.
func loadTicketKeysFile(path string) (ticket.KeySet, error) {
	data, err := readSecretFile(path, "TICKET_KEYS_FILE")
	if err != nil {
		return ticket.KeySet{}, err
	}
	root, err := object(data)
	if err != nil {
		return ticket.KeySet{}, fmt.Errorf("TICKET_KEYS_FILE: invalid JSON object")
	}
	for k := range root {
		if k != "active_key" && k != "keys" {
			return ticket.KeySet{}, fmt.Errorf("TICKET_KEYS_FILE: unknown field")
		}
	}
	activeRaw, ok := root["active_key"]
	if !ok || len(activeRaw) == 0 || activeRaw[0] != '"' {
		return ticket.KeySet{}, fmt.Errorf("TICKET_KEYS_FILE: missing or invalid active_key")
	}
	var activeID string
	if json.Unmarshal(activeRaw, &activeID) != nil || activeID == "" {
		return ticket.KeySet{}, fmt.Errorf("TICKET_KEYS_FILE: invalid active_key")
	}
	keysRaw, ok := root["keys"]
	if !ok {
		return ticket.KeySet{}, fmt.Errorf("TICKET_KEYS_FILE: missing keys")
	}
	keysObj, err := object(keysRaw)
	if err != nil {
		return ticket.KeySet{}, fmt.Errorf("TICKET_KEYS_FILE: invalid keys object")
	}
	ks := ticket.KeySet{ActiveID: activeID, Keys: make(map[string][]byte, len(keysObj))}
	for id, raw := range keysObj {
		var encoded string
		if len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &encoded) != nil {
			return ticket.KeySet{}, fmt.Errorf("TICKET_KEYS_FILE: invalid key entry")
		}
		b, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			return ticket.KeySet{}, fmt.Errorf("TICKET_KEYS_FILE: invalid key entry")
		}
		ks.Keys[id] = b
	}
	return ks, nil
}
