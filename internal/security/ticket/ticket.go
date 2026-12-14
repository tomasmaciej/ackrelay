package ticket

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/tomasmaciej/ackrelay/internal/domain"
)

const Version uint32 = 1
const maxRetiredKeys = 1024

var encoding = base64.RawURLEncoding.Strict()

type Manager struct {
	mu                                                                                            sync.Mutex
	cfg                                                                                           Config
	keys                                                                                          KeySet
	replay                                                                                        replayCache
	revocations                                                                                   revocationCache
	now                                                                                           func() time.Time
	lastSeen                                                                                      time.Time
	lastElapsed                                                                                   time.Duration
	elapsed                                                                                       func() time.Duration
	epoch                                                                                         [32]byte
	retired                                                                                       map[string]time.Time
	verified, rejectedInvalid, rejectedExpired, rejectedReplay, rejectedRevoked, rejectedCapacity atomic.Uint64
}

func NewManager(cfg Config, keys KeySet) (*Manager, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	k, err := copyKeys(keys, cfg.MaxKeys)
	if err != nil {
		return nil, err
	}
	start := time.Now()
	m := &Manager{cfg: cfg, keys: k, replay: newReplayCache(), revocations: newRevocationCache(), now: time.Now, elapsed: func() time.Duration { return time.Since(start) }, retired: make(map[string]time.Time)}
	if _, err := rand.Read(m.epoch[:]); err != nil {
		return nil, fmt.Errorf("ticket instance entropy: %w", err)
	}
	return m, nil
}
func validKeyID(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}
func copyKeys(in KeySet, max int) (KeySet, error) {
	if err := in.Validate(max); err != nil {
		return KeySet{}, err
	}
	out := KeySet{ActiveID: in.ActiveID, Keys: make(map[string][]byte, len(in.Keys))}
	for id, key := range in.Keys {
		out.Keys[id] = bytes.Clone(key)
	}
	return out, nil
}

// Rotate atomically replaces the key ring. Retain old keys until their tickets expire.
// A retained key ID cannot change its secret. Removed IDs cannot be restored
// while old tickets might be valid. Always use new IDs, including across restarts.
func (m *Manager) Rotate(keys KeySet) error {
	k, err := copyKeys(keys, m.cfg.MaxKeys)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.clock()
	for id, until := range m.retired {
		if !now.Before(until) {
			delete(m.retired, id)
		}
	}
	for id, key := range k.Keys {
		if _, retired := m.retired[id]; retired {
			return fmt.Errorf("retired ticket key ID still in validity window")
		}
		if old, ok := m.keys.Keys[id]; ok && !hmac.Equal(old, key) {
			return fmt.Errorf("ticket key ID reused with different secret")
		}
	}
	removed := 0
	for id := range m.keys.Keys {
		if _, ok := k.Keys[id]; !ok {
			removed++
		}
	}
	if removed > maxRetiredKeys-len(m.retired) {
		return domain.ErrCapacity
	}
	for id := range m.keys.Keys {
		if _, ok := k.Keys[id]; !ok {
			m.retired[id] = now.Add(m.cfg.MaxTTL + m.cfg.ClockSkew)
		}
	}
	m.keys = k
	return nil
}
func validText(s string, max int, optional bool) bool {
	if s == "" {
		return optional
	}
	if len(s) > max || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r < 32 || r == 127 {
			return false
		}
	}
	return true
}
func (m *Manager) validateIdentity(c domain.TicketClaims) error {
	if !c.Transport.Valid() {
		return domain.ErrInvalidTransport
	}
	if !validText(c.UserID, m.cfg.MaxIDBytes, false) || !validText(c.DeviceID, m.cfg.MaxIDBytes, true) {
		return domain.ErrTicketInvalid
	}
	if !validText(string(c.ClientKind), m.cfg.MaxIDBytes, true) {
		return domain.ErrInvalidClientKind
	}
	return nil
}
func sign(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(data))
	return mac.Sum(nil)
}

// signature binds tickets to this Manager's random lifetime without persisting replay state.
func (m *Manager) signature(key []byte, body string) []byte {
	return sign(key, "ackrelay/ticket/instance/v1:"+string(m.epoch[:])+body)
}

// Mint issues a ticket. Zero TTL selects DefaultTTL; negative or excessive TTL is rejected.
func (m *Manager) Mint(userID string, transport domain.Transport, kind domain.ClientKind, deviceID string, ttl time.Duration) (string, domain.TicketClaims, error) {
	var zero domain.TicketClaims
	if ttl == 0 {
		ttl = m.cfg.DefaultTTL
	}
	if ttl < time.Second || ttl > m.cfg.MaxTTL || ttl%time.Second != 0 {
		return "", zero, domain.ErrTicketInvalid
	}
	c := domain.TicketClaims{Version: Version, UserID: userID, Transport: transport, ClientKind: kind, DeviceID: deviceID}
	if err := m.validateIdentity(c); err != nil {
		return "", zero, err
	}
	var nonce [24]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", zero, err
	}
	c.Nonce = encoding.EncodeToString(nonce[:])
	m.mu.Lock()
	defer m.mu.Unlock()
	c.KeyID = m.keys.ActiveID
	c.IssuedAt = m.clock()
	c.ExpiresAt = c.IssuedAt.Add(ttl)
	payload, err := json.Marshal(c)
	if err != nil {
		return "", zero, err
	}
	body := "v1." + c.KeyID + "." + encoding.EncodeToString(payload)
	token := body + "." + encoding.EncodeToString(m.signature(m.keys.Keys[c.KeyID], body))
	if len(token) > m.cfg.MaxTokenBytes {
		return "", zero, domain.ErrTicketInvalid
	}
	return token, c, nil
}

// MaxIDBytes returns the configured maximum identifier length for tickets.
func (m *Manager) MaxIDBytes() int { return m.cfg.MaxIDBytes }

// Revoke invalidates all unused tickets previously minted for userID (or for
// the specific (userID, deviceID) pair when deviceID is non-empty). Tickets
// minted strictly after Revoke returns remain valid even within the same wall-clock tick.
func (m *Manager) Revoke(userID, deviceID string) error {
	if !validText(userID, m.cfg.MaxIDBytes, false) || !validText(deviceID, m.cfg.MaxIDBytes, true) {
		return domain.ErrInvalidRecipients
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.clock()
	expires := now.Add(m.cfg.MaxTTL + m.cfg.ClockSkew)
	if err := m.revocations.revoke(revocationKey{userID: userID, deviceID: deviceID}, now, expires, now, m.cfg.MaxRevocations); err != nil {
		return err
	}
	// Advance the monotonic high-water mark by 1ns so tickets minted after Revoke
	// always carry IssuedAt > cutoff, even under coarse or frozen clocks.
	if !m.lastSeen.After(now) {
		m.lastSeen = now.Add(1)
	}
	return nil
}

// CheckNotRevoked re-checks revocation after a handshake reserves a registry
// slot, closing the race window between Verify and registry.Disconnect.
func (m *Manager) CheckNotRevoked(c domain.TicketClaims) error {
	m.mu.Lock()
	revoked := m.revocations.isRevoked(c.UserID, c.DeviceID, c.IssuedAt, m.clock())
	m.mu.Unlock()
	if revoked {
		m.rejectedRevoked.Add(1)
		return domain.ErrTicketRevoked
	}
	return nil
}

// Verify authenticates AND atomically consumes a ticket unless AllowReuse is enabled.
// Call only once per handshake, after transport-level validation. Never trust client-supplied transport.
func (m *Manager) Verify(token string, expected domain.Transport) (domain.TicketClaims, error) {
	claims, err := m.verify(token, expected, true)
	if err == nil {
		m.verified.Add(1)
	} else {
		m.recordRejection(err)
	}
	return claims, err
}

// Check authenticates without consuming. Only Verify authorizes a session;
// another handshake may consume the ticket between these calls.
func (m *Manager) Check(token string, expected domain.Transport) error {
	_, err := m.verify(token, expected, false)
	if err != nil {
		m.recordRejection(err)
	}
	return err
}

func (m *Manager) verify(token string, expected domain.Transport, consume bool) (domain.TicketClaims, error) {
	var zero domain.TicketClaims
	if !expected.Valid() || len(token) > m.cfg.MaxTokenBytes || strings.ContainsAny(token, "\r\n") {
		return zero, domain.ErrTicketInvalid
	}
	p := strings.SplitN(token, ".", 5)
	if len(p) != 4 || p[0] != "v1" || !validKeyID(p[1]) {
		return zero, domain.ErrTicketInvalid
	}
	sig, err := encoding.DecodeString(p[3])
	if err != nil || len(sig) != sha256.Size {
		return zero, domain.ErrTicketInvalid
	}
	m.mu.Lock()
	key, ok := m.keys.Keys[p[1]]
	m.mu.Unlock()
	if !ok || !hmac.Equal(sig, m.signature(key, strings.Join(p[:3], "."))) {
		return zero, domain.ErrTicketInvalid
	}
	raw, err := encoding.DecodeString(p[2])
	if err != nil {
		return zero, domain.ErrTicketInvalid
	}
	var c domain.TicketClaims
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&c) != nil || dec.Decode(new(any)) != io.EOF {
		return zero, domain.ErrTicketInvalid
	}
	// Only canonical claims produced by this version are accepted (also rejects duplicate JSON fields).
	canonical, err := json.Marshal(c)
	if err != nil || !bytes.Equal(raw, canonical) {
		return zero, domain.ErrTicketInvalid
	}
	nonce, err := encoding.DecodeString(c.Nonce)
	if err != nil || len(nonce) != 24 || encoding.EncodeToString(nonce) != c.Nonce || c.Version != Version || c.KeyID != p[1] || c.Transport != expected || m.validateIdentity(c) != nil {
		return zero, domain.ErrTicketInvalid
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	// A rotation may have removed the key while signature and claims were checked.
	if current, ok := m.keys.Keys[p[1]]; !ok || !hmac.Equal(current, key) {
		return zero, domain.ErrTicketInvalid
	}
	now := m.clock()
	if c.IssuedAt.IsZero() || c.IssuedAt.After(now.Add(m.cfg.ClockSkew)) || !c.ExpiresAt.After(c.IssuedAt) || c.ExpiresAt.Sub(c.IssuedAt) > m.cfg.MaxTTL {
		return zero, domain.ErrTicketInvalid
	}
	if !now.Before(c.ExpiresAt) {
		return zero, domain.ErrTicketExpired
	}
	if m.revocations.isRevoked(c.UserID, c.DeviceID, c.IssuedAt, now) {
		return zero, domain.ErrTicketRevoked
	}
	if !m.cfg.AllowReuse {
		if !consume {
			m.replay.purge(now)
			if _, ok := m.replay.used[c.Nonce]; ok {
				return zero, domain.ErrTicketReplay
			}
			if len(m.replay.used) >= m.cfg.MaxConsumed {
				return zero, domain.ErrCapacity
			}
			return c, nil
		}
		if err := m.replay.consume(c.Nonce, c.ExpiresAt, now, m.cfg.MaxConsumed); err != nil {
			return zero, err
		}
	}
	return c, nil
}

func (m *Manager) recordRejection(err error) {
	switch {
	case errors.Is(err, domain.ErrTicketExpired):
		m.rejectedExpired.Add(1)
	case errors.Is(err, domain.ErrTicketReplay):
		m.rejectedReplay.Add(1)
	case errors.Is(err, domain.ErrTicketRevoked):
		m.rejectedRevoked.Add(1)
	case errors.Is(err, domain.ErrCapacity):
		m.rejectedCapacity.Add(1)
	default:
		m.rejectedInvalid.Add(1)
	}
}

type Stats struct {
	Consumed, Revocations, Retired                                                                int
	Verified, RejectedInvalid, RejectedExpired, RejectedReplay, RejectedRevoked, RejectedCapacity uint64
}

func (m *Manager) Stats() Stats {
	m.mu.Lock()
	consumed, revocations, retired := len(m.replay.used), len(m.revocations.entries), len(m.retired)
	m.mu.Unlock()
	return Stats{Consumed: consumed, Revocations: revocations, Retired: retired, Verified: m.verified.Load(), RejectedInvalid: m.rejectedInvalid.Load(), RejectedExpired: m.rejectedExpired.Load(), RejectedReplay: m.rejectedReplay.Load(), RejectedRevoked: m.rejectedRevoked.Load(), RejectedCapacity: m.rejectedCapacity.Load()}
}

// PurgeExpired releases expired replay and revocation entries. Verify and Revoke also purge lazily.
func (m *Manager) PurgeExpired() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.clock()
	return m.replay.purge(now) + m.revocations.purge(now)
}

// clock is called under mu. Do not resurrect expired credentials after a clock rollback.
func (m *Manager) clock() time.Time {
	wall := m.now().UTC()
	elapsed := m.elapsed()
	if m.lastSeen.IsZero() {
		m.lastSeen, m.lastElapsed = wall, elapsed
		return wall
	}
	// Advance even while the wall clock is behind its previous high-water mark.
	if elapsed > m.lastElapsed {
		m.lastSeen = m.lastSeen.Add(elapsed - m.lastElapsed)
		m.lastElapsed = elapsed
	}
	if wall.After(m.lastSeen) {
		m.lastSeen = wall
	}
	return m.lastSeen
}
