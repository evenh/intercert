package server

import (
	"context"
	"strings"
	"sync"
)

type renewalSubscriptions struct {
	mu          sync.Mutex
	subscribers map[chan string]map[string]struct{}
}

func (s *renewalSubscriptions) subscribe(names []string) (<-chan string, func()) {
	wanted := make(map[string]struct{}, len(names))
	for _, name := range names {
		wanted[renewalName(name)] = struct{}{}
	}
	events := make(chan string, len(wanted))
	s.mu.Lock()
	if s.subscribers == nil {
		s.subscribers = make(map[chan string]map[string]struct{})
	}
	s.subscribers[events] = wanted
	s.mu.Unlock()
	return events, func() {
		s.mu.Lock()
		delete(s.subscribers, events)
		s.mu.Unlock()
	}
}

func (s *renewalSubscriptions) publish(_ context.Context, event string, data map[string]any) error {
	if event != "cert_obtained" || data["renewal"] != true {
		return nil
	}
	identifier, _ := data["identifier"].(string)
	if identifier == "" {
		return nil
	}
	name := renewalName(identifier)
	s.mu.Lock()
	defer s.mu.Unlock()
	for events, wanted := range s.subscribers {
		if _, ok := wanted[name]; ok {
			select {
			case events <- name:
			default:
				// shortcut: slow clients recover missed events through periodic reconciliation.
			}
		}
	}
	return nil
}

func renewalName(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}
