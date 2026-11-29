package registry

import (
	"slices"
	"strings"

	"github.com/tomasmaciej/ackrelay/internal/domain"
)

func (r *Registry) removeLocked(e *entry) {
	i := e.info
	if r.byID[i.ID] != e {
		return
	}
	delete(r.byID, i.ID)
	delete(r.byUser[i.UserID], i.ID)
	if len(r.byUser[i.UserID]) == 0 {
		delete(r.byUser, i.UserID)
	}
	if i.DeviceID != "" {
		k := deviceKey{i.UserID, i.DeviceID}
		delete(r.byDevice[k], i.ID)
		if len(r.byDevice[k]) == 0 {
			delete(r.byDevice, k)
		}
	}
}

func (r *Registry) matchesLocked(t domain.Target) []*entry {
	var out []*entry
	add := func(e *entry) {
		if e != nil && e.info.UserID == t.UserID && !closed(e.s) {
			out = append(out, e)
		}
	}
	switch {
	case t.SessionID != "":
		add(r.byID[t.SessionID])
	case t.DeviceID != "":
		for _, e := range r.byDevice[deviceKey{t.UserID, t.DeviceID}] {
			add(e)
		}
	default:
		for _, e := range r.byUser[t.UserID] {
			add(e)
		}
	}
	return out
}

// Resolve returns a point-in-time registry membership snapshot.
func (r *Registry) Resolve(t domain.Target) ([]domain.Session, error) {
	if err := t.Validate(domain.DefaultLimits()); err != nil {
		return nil, err
	}
	r.mu.RLock()
	if r.closing {
		r.mu.RUnlock()
		return nil, domain.ErrShuttingDown
	}
	es := r.matchesLocked(t)
	r.mu.RUnlock()
	sortEntries(es)
	out := make([]domain.Session, 0, len(es))
	for _, e := range es {
		out = append(out, e.s)
	}
	return out, nil
}

// ResolveMany captures all selectors under one read lock. The total match bound
// is enforced while taking the snapshot, before building the routing graph.
func (r *Registry) ResolveMany(targets []domain.Target, maxMatches int) ([][]domain.Session, error) {
	for _, t := range targets {
		if err := t.Validate(domain.DefaultLimits()); err != nil {
			return nil, err
		}
	}
	r.mu.RLock()
	if r.closing {
		r.mu.RUnlock()
		return nil, domain.ErrShuttingDown
	}
	all := make([][]*entry, len(targets))
	remaining := maxMatches
	// Cache liveness for entries shared by overlapping selectors; replacement cannot
	// interleave with this snapshot, and a subsequent disconnect is checked at enqueue.
	var live map[*entry]bool
	if len(targets) > 1 {
		live = make(map[*entry]bool)
	}
	for i, t := range targets {
		add := func(e *entry) bool {
			if e == nil || e.info.UserID != t.UserID {
				return true
			}
			ok, seen := live[e]
			if !seen {
				ok = !closed(e.s)
				if live != nil {
					live[e] = ok
				}
			}
			if !ok {
				return true
			}
			if remaining <= 0 {
				return false
			}
			all[i] = append(all[i], e)
			remaining--
			return true
		}
		ok := true
		switch {
		case t.SessionID != "":
			ok = add(r.byID[t.SessionID])
		case t.DeviceID != "":
			for _, e := range r.byDevice[deviceKey{t.UserID, t.DeviceID}] {
				if !add(e) {
					ok = false
					break
				}
			}
		default:
			for _, e := range r.byUser[t.UserID] {
				if !add(e) {
					ok = false
					break
				}
			}
		}
		if !ok {
			r.mu.RUnlock()
			return nil, domain.ErrCapacity
		}
	}
	r.mu.RUnlock()
	out := make([][]domain.Session, len(all))
	for i, es := range all {
		sortEntries(es)
		out[i] = make([]domain.Session, 0, len(es))
		for _, e := range es {
			out[i] = append(out[i], e.s)
		}
	}
	return out, nil
}

func sortEntries(entries []*entry) {
	slices.SortFunc(entries, func(a, b *entry) int { return strings.Compare(a.info.ID, b.info.ID) })
}

func (r *Registry) addLocked(e *entry) {
	i := e.info
	r.byID[i.ID] = e
	if r.byUser[i.UserID] == nil {
		r.byUser[i.UserID] = make(map[string]*entry)
	}
	r.byUser[i.UserID][i.ID] = e
	if i.DeviceID != "" {
		k := deviceKey{user: i.UserID, device: i.DeviceID}
		if r.byDevice[k] == nil {
			r.byDevice[k] = make(map[string]*entry)
		}
		r.byDevice[k][i.ID] = e
	}
}

func (r *Registry) replacementsLocked(i domain.SessionInfo) []*entry {
	var entries []*entry
	if r.cfg.ReplaceDevice && i.DeviceID != "" {
		for _, e := range r.byDevice[deviceKey{user: i.UserID, device: i.DeviceID}] {
			entries = append(entries, e)
		}
	}
	return entries
}

func (r *Registry) pruneClosedLocked(entries map[string]*entry) {
	for _, e := range entries {
		if closed(e.s) {
			r.removeLocked(e)
		}
	}
}
