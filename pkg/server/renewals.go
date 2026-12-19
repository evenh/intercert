package server

import (
	"context"
	"database/sql"
	"log/slog"
	"maps"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"time"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
	"github.com/evenh/intercert/pkg/store"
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
	// notify tells all replicas about a renewal. Each replica then calls deliver.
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
func (s *renewalSubscriptions) subscribe(machineID string, names []string) (<-chan *api.OnCertificateRenewalResponse, func()) {
	wanted := make(map[string]struct{}, len(names))
	for _, name := range names {
		wanted[renewalName(name)] = struct{}{}
	}
	// The queue holds two events for each name, so a reconcile and a renewal do not fill it.
	events := make(chan *api.OnCertificateRenewalResponse, 2*len(wanted)+2)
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
	if event != eventObtained || data["renewal"] != true {
		return nil
	}
	identifier, _ := orderEvent(data)
	if identifier == "" {
		return nil
	}
	// The renewal is complete, so the notification must not stop with the ctx of CertMagic. Each
	// try has a deadline, because CertMagic waits for this function.
	var err error
	for attempt := range notifyAttempts {
		if attempt > 0 {
			time.Sleep(notifyRetryDelay)
		}
		notifyCtx, cancel := writeContext(ctx)
		err = s.notify(notifyCtx, identifier)
		cancel()
		if err == nil {
			return nil
		}
	}
	s.deliver(identifier) // The streams of this replica still get the event.
	return err
}

const (
	// notifyAttempts is the number of tries to tell the other replicas about a renewal. If all
	// fail, the other replicas get the renewal when their listener connects again, or at the
	// reconcile of the client.
	notifyAttempts   = 3
	notifyRetryDelay = time.Second
)

// Many streams that get an event at the same time make their machines ask for certificates at
// the same time. To prevent this thundering herd, an event for more than one stream goes to each
// stream after a random delay. The longest delay grows with the number of streams.
const (
	spreadPerStream = 50 * time.Millisecond
	spreadLongest   = 2 * time.Minute
)

// spread returns a random delay for one of n streams that get the same event. One stream gets no
// delay.
func spread(n int) time.Duration {
	if n <= 1 {
		return 0
	}
	return rand.N(min(time.Duration(n)*spreadPerStream, spreadLongest)) //nolint:gosec // The spread needs no crypto random.
}

// deliver sends a renewal event for dnsName to each stream of this replica that wants it.
func (s *renewalSubscriptions) deliver(dnsName string) {
	name := renewalName(dnsName)
	s.mu.Lock()
	defer s.mu.Unlock()
	var streams []chan *api.OnCertificateRenewalResponse
	for events, sub := range s.subscribers {
		if _, ok := sub.names[name]; ok {
			streams = append(streams, events)
		}
	}
	for _, events := range streams {
		s.sendAfter(spread(len(streams)), events, []string{name})
	}
}

// sendAfter sends a renewal event for each name to the stream after delay, if the stream is still
// open then. The caller holds s.mu.
func (s *renewalSubscriptions) sendAfter(delay time.Duration, events chan *api.OnCertificateRenewalResponse, names []string) {
	sendAll := func() {
		for _, name := range names {
			if !s.send(events, &api.OnCertificateRenewalResponse{DnsName: name}) {
				return
			}
		}
	}
	if delay == 0 {
		sendAll()
		return
	}
	time.AfterFunc(delay, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if _, ok := s.subscribers[events]; ok {
			sendAll()
		}
	})
}

// send gives event to a stream. The caller holds s.mu. If the queue of the stream is full, send
// closes it, removes the stream and returns false. Then the caller must not send to it again. The
// handler ends the call, the client connects again, and its reconcile gets what the stream lost.
func (s *renewalSubscriptions) send(events chan *api.OnCertificateRenewalResponse, event *api.OnCertificateRenewalResponse) bool {
	select {
	case events <- event:
		return true
	default:
		close(events)
		delete(s.subscribers, events)
		return false
	}
}

// deliverReconcile tells the streams of the machine to ask for all of their certificates again. An
// empty machineID means all machines. The client gets a renewal event for each of its names. The
// streams of all machines get the events with the spread delay.
func (s *renewalSubscriptions) deliverReconcile(machineID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	targets := map[chan *api.OnCertificateRenewalResponse][]string{}
	for events, sub := range s.subscribers {
		if machineID == "" || sub.machineID == machineID {
			targets[events] = slices.Collect(maps.Keys(sub.names))
		}
	}
	for events, names := range targets {
		delay := time.Duration(0)
		if machineID == "" {
			delay = spread(len(targets))
		}
		s.sendAfter(delay, events, names)
	}
}

// deliverChanged sends a renewal event for each certificate that changed since the time, to the
// streams that want it. The listener calls it after a new connection, because the notifications of
// the time without a connection are lost. A client that already has the certificate ignores the
// event.
func (s *renewalSubscriptions) deliverChanged(ctx context.Context, db *sql.DB, since time.Time, logger *slog.Logger) error {
	keys, err := store.ChangedCertificates(ctx, db, since)
	if err != nil {
		return err
	}
	for _, key := range keys {
		name, ok := certificateName(key)
		if !ok {
			continue
		}
		logger.InfoContext(ctx, "sent a renewal that the listener missed", "dns_name", name)
		s.deliver(name)
	}
	return nil
}

// certificateName returns the DNS name in the storage key certificates/<issuer>/<name>/<name>.crt.
// CertMagic writes a wildcard as "wildcard_".
func certificateName(key string) (string, bool) {
	parts := strings.Split(key, "/")
	if len(parts) < 4 {
		return "", false
	}
	name := strings.TrimSuffix(parts[len(parts)-1], ".crt")
	if rest, ok := strings.CutPrefix(name, "wildcard_"); ok {
		name = "*" + rest
	}
	return name, true
}

// end closes each stream of the machine on this replica. The handler then makes sure that the
// machine is still approved, and ends the call. An empty machineID ends no stream.
func (s *renewalSubscriptions) end(machineID string) {
	if machineID == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for events, sub := range s.subscribers {
		if sub.machineID == machineID {
			close(events)
			delete(s.subscribers, events)
		}
	}
}

// deliverCheck sends a check request to each stream of the machine on this replica.
func (s *renewalSubscriptions) deliverCheck(machineID, dnsName, checkID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for events, sub := range s.subscribers {
		if sub.machineID == machineID {
			s.send(events, &api.OnCertificateRenewalResponse{DnsName: dnsName, CheckId: checkID})
		}
	}
}

func renewalName(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}
