package registry

import (
	"encoding/base64"
	"encoding/json"

	"github.com/tomasmaciej/ackrelay/internal/domain"
)

type cursor struct {
	Target domain.Target
	After  string
}

// Presence returns a page of a live index; successive pages are not a stable snapshot.
func (r *Registry) Presence(req domain.PresenceRequest) (domain.PresenceResult, error) {
	if err := req.Target.Validate(domain.DefaultLimits()); err != nil {
		return domain.PresenceResult{}, err
	}
	n := int(req.PageSize)
	if n == 0 {
		n = r.cfg.DefaultPageSize
	}
	if n < 0 || n > r.cfg.MaxPageSize {
		return domain.PresenceResult{}, domain.ErrInvalidLimits
	}
	c, err := decodePageToken(req.PageToken, req.Target)
	if err != nil {
		return domain.PresenceResult{}, err
	}
	r.mu.RLock()
	es := r.matchesLocked(req.Target)
	r.mu.RUnlock()
	sortEntries(es)
	out := domain.PresenceResult{Sessions: make([]domain.SessionInfo, 0)}
	for _, e := range es {
		if e.info.ID <= c.After {
			continue
		}
		if len(out.Sessions) == n {
			token, err := encodePageToken(req.Target, out.Sessions[n-1].ID)
			if err != nil {
				return domain.PresenceResult{}, err
			}
			out.NextPageToken = token
			break
		}
		out.Sessions = append(out.Sessions, e.info)
	}
	return out, nil
}

const maxPageTokenBytes = 4096

func encodePageToken(target domain.Target, after string) (string, error) {
	data, err := json.Marshal(cursor{Target: target, After: after})
	if err != nil {
		return "", err
	}
	token := base64.RawURLEncoding.EncodeToString(data)
	if len(token) > maxPageTokenBytes {
		return "", domain.ErrInvalidPageToken
	}
	return token, nil
}

func decodePageToken(token string, target domain.Target) (cursor, error) {
	if token == "" {
		return cursor{}, nil
	}
	if len(token) > maxPageTokenBytes {
		return cursor{}, domain.ErrInvalidPageToken
	}
	data, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return cursor{}, domain.ErrInvalidPageToken
	}
	var c cursor
	if err := json.Unmarshal(data, &c); err != nil || c.Target != target || c.After == "" {
		return cursor{}, domain.ErrInvalidPageToken
	}
	if err := (domain.Target{UserID: target.UserID, SessionID: c.After}).Validate(domain.DefaultLimits()); err != nil {
		return cursor{}, domain.ErrInvalidPageToken
	}
	return c, nil
}
