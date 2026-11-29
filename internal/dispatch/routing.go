package dispatch

import (
	"context"
	"slices"
	"strings"

	"github.com/tomasmaciej/ackrelay/internal/domain"
)

type candidate struct {
	id      string
	session domain.Session
	queued  bool
}

type routing struct {
	candidates []candidate
	members    [][]int
	order      []int
}

func (s *PublishService) resolve(ctx context.Context, targets []domain.Target) (routing, error) {
	r := routing{members: make([][]int, len(targets))}
	var index map[string]int
	snapshots, err := s.registry.ResolveMany(targets, s.cfg.MaxTargetMatches)
	if err != nil {
		return routing{}, err
	}
	for i, sessions := range snapshots {
		if err := ctx.Err(); err != nil {
			return routing{}, err
		}
		if len(sessions) > s.cfg.MaxCandidates {
			return routing{}, domain.ErrCapacity
		}
		if len(sessions) == 0 {
			continue
		}
		if index == nil {
			index = make(map[string]int, len(sessions))
			r.candidates = make([]candidate, 0, len(sessions))
			r.order = make([]int, 0, len(sessions))
		}
		// Registry.Resolve returns sessions sorted by ID.
		r.members[i] = make([]int, 0, len(sessions))
		for _, sess := range sessions {
			if err := ctx.Err(); err != nil {
				return routing{}, err
			}
			id := sess.Info().ID
			n, exists := index[id]
			if !exists {
				if len(r.candidates) >= s.cfg.MaxCandidates {
					return routing{}, domain.ErrCapacity
				}
				n = len(r.candidates)
				index[id] = n
				r.candidates = append(r.candidates, candidate{id: id, session: sess})
				r.order = append(r.order, n)
			}
			r.members[i] = append(r.members[i], n)
		}
	}
	slices.SortFunc(r.order, func(a, b int) int { return strings.Compare(r.candidates[a].id, r.candidates[b].id) })
	if err := ctx.Err(); err != nil {
		return routing{}, err
	}
	return r, nil
}

func (r routing) sessionIDs() []string {
	ids := make([]string, len(r.order))
	for i, n := range r.order {
		ids[i] = r.candidates[n].id
	}
	return ids
}
