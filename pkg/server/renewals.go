package server

import (
	"context"
	"strings"
	"sync"
)

// renewalSubscriptions sends renewal events to the renewal streams of the machines.
type renewalSubscriptions struct {
	mu          sync.Mutex
	subscribers map[chan string]map[string]struct{}
	// notify tells all replicas about a renewal. Each replica then calls deliver. If notify is
	// nil, publish delivers to the streams of this replica only.
	notify func(ctx context.Context, dnsName string) error
}

// count returns the number of open streams.
func (s *renewalSubscriptions) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.subscribers)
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

// publish is the CertMagic OnEvent function. CertMagic calls it only on the replica that renewed
// the certificate.
func (s *renewalSubscriptions) publish(ctx context.Context, event string, data map[string]any) error {
	if event != "cert_obtained" || data["renewal"] != true {
		return nil
	}
	identifier, _ := data["identifier"].(string)
	if identifier == "" {
		return nil
	}
	if s.notify == nil {
		s.deliver(identifier)
		return nil
	}
	// The renewal is complete, so the notification must not stop with the ctx of CertMagic.
	if err := s.notify(context.WithoutCancel(ctx), identifier); err != nil {
		s.deliver(identifier) // The streams of this replica still get the event.
		return err
	}
	return nil
}

// deliver sends a renewal event for dnsName to each stream of this replica that wants it.
func (s *renewalSubscriptions) deliver(dnsName string) {
	name := renewalName(dnsName)
	s.mu.Lock()
	defer s.mu.Unlock()
	for events, wanted := range s.subscribers {
		if _, ok := wanted[name]; ok {
			select {
			case events <- name:
			default:
				// ponytail: drop the event for a slow client. The hourly reconcile of the client gets the certificate.
			}
		}
	}
}

func renewalName(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}
