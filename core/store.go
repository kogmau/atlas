package core

import (
	"sort"
	"sync"
	"time"
)

// Store is an append-only, deduplicating fact store. Adding a fact whose
// Kind+Key already exists merges it (observation count increments, confidence
// upgrades to the higher of the two) instead of creating a duplicate. Systemic
// findings (e.g. a missing header present on every endpoint) collapse naturally
// by being added under a deliberately coarse Key.
type Store struct {
	mu    sync.Mutex
	facts map[string]*Fact
}

func NewStore() *Store {
	return &Store{facts: make(map[string]*Fact)}
}

func factID(kind Kind, key string) string { return string(kind) + "|" + key }

// Add inserts or merges a fact. A missing Key defaults to the Value.
func (s *Store) Add(f Fact) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if f.Key == "" {
		f.Key = f.Value
	}
	now := time.Now().UTC()
	id := factID(f.Kind, f.Key)

	if ex, ok := s.facts[id]; ok {
		ex.Observations++
		ex.LastSeen = now
		if f.Confidence > ex.Confidence {
			ex.Confidence = f.Confidence
		}
		for k, v := range f.Attrs {
			if ex.Attrs == nil {
				ex.Attrs = make(map[string]string)
			}
			if _, exists := ex.Attrs[k]; !exists {
				ex.Attrs[k] = v
			}
		}
		return
	}

	f.Observations = 1
	f.FirstSeen = now
	f.LastSeen = now
	s.facts[id] = &f
}

// Facts returns a stable-sorted snapshot.
func (s *Store) Facts() []Fact {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Fact, 0, len(s.facts))
	for _, f := range s.facts {
		out = append(out, *f)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].Key < out[j].Key
	})
	return out
}

// Len is the number of distinct facts.
func (s *Store) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.facts)
}
