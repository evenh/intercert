package server

import (
	"context"
	"strings"
	"sync"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
)

// subscriber is a renewal stream: the machine and the names that it wants.
type subscriber struct {
	machineID string
	names     map[string]struct{}
}

// renewalSubscriptions sends renewal events and check requests to the renewal streams of the
// machines.
type renewalSubscriptions struct {
	mu          sync.Mutex
	subscribers map[chan *api.OnCertificateRenewalResponse]subscriber
	// notify tells all replicas about a renewal. Each replica then calls deliver. If notify is
	// nil, publish delivers to the streams of this replica only.
	notify func(ctx context.Context, dnsName string) error
}

// maxRenewalStreams is the largest number of renewal streams of one machine. A client opens
// one. The margin is for a stream that the server has not closed yet after a reconnect.
const maxRenewalStreams = 4

// streams returns the number of open streams of the machine.
func (s *renewalSubscriptions) streams(machineID string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, sub := range s.subscribers {
		if sub.machineID == machineID {
			n++
		}
	}
	return n
}

// count returns the number of open streams.
func (s *renewalSubscriptions) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.subscribers)
}

// subscribe returns the events for the stream of the machine with the names.
func (s *renewalSubscriptions) subscribe(
	machineID string,
	names []string,
) (<-chan *api.OnCertificateRenewalResponse, func()) {
	wanted := make(map[string]struct{}, len(names))
	for _, name := range names {
		wanted[renewalName(name)] = struct{}{}
	}
	events := make(chan *api.OnCertificateRenewalResponse, len(wanted)+1)
	s.mu.Lock()
	if s.subscribers == nil {
		s.subscribers = make(map[chan *api.OnCertificateRenewalResponse]subscriber)
	}
	s.subscribers[events] = subscriber{machineID: machineID, names: wanted}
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
	for events, sub := range s.subscribers {
		if _, ok := sub.names[name]; ok {
			select {
			case events <- &api.OnCertificateRenewalResponse{DnsName: name}:
			default:
				// ponytail: drop the event for a slow client. The hourly reconcile of the client gets the certificate.
			}
		}
	}
}

// deliverCheck sends a check request to each stream of the machine on this replica.
func (s *renewalSubscriptions) deliverCheck(machineID, dnsName, checkID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for events, sub := range s.subscribers {
		if sub.machineID == machineID {
			select {
			case events <- &api.OnCertificateRenewalResponse{DnsName: dnsName, CheckId: checkID}:
			default: // The request times out, and the administrator can try again.
			}
		}
	}
}

func renewalName(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}
