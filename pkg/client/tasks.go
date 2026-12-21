package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
)

const (
	// renewalReconnectFirst and renewalReconnectLongest limit the wait before the client opens
	// the renewal stream again. The wait has jitter, so that the machines do not all come back at
	// the same time after a restart of the server.
	renewalReconnectFirst   = time.Second
	renewalReconnectLongest = 30 * time.Second
	// renewalStableAfter is the time that a stream must stay open before the next reconnect is
	// fast again. A server that accepts a stream and then ends it must not get a reconnect each
	// second from all machines.
	renewalStableAfter = time.Minute
)

// syncSpread is the longest random wait before the reconcile after a new renewal stream. After a
// restart of a replica, all of its machines connect again at the same time. Without the wait,
// they all ask for their certificates at the same time.
const syncSpread = 30 * time.Second

// jitter returns a random duration from d/2 to d.
func jitter(d time.Duration) time.Duration {
	return d/2 + rand.N(d/2+1) //nolint:gosec // The jitter needs no crypto random.
}

// startRetryLongest is the longest wait between two tries to reach the server at start. A
// machine often starts before its network, so the client waits and does not exit.
const startRetryLongest = 5 * time.Minute

// pingUntilUp pings the server until it answers. It returns nil if ctx is done first. It returns
// an error if the identity expires before the server answers. The renewal of the identity has not
// started yet, so the service manager must start the client again, and the machine enrolls again.
func pingUntilUp(ctx context.Context, client api.CertificateIssuerServiceClient, id *machineIdentity, schedule *reconcileSchedule, logger *slog.Logger) error {
	for delay := renewalReconnectFirst; ; delay = min(delay*2, startRetryLongest) {
		err := pingServer(ctx, client, schedule)
		if err == nil || ctx.Err() != nil {
			return nil //nolint:nilerr // A canceled ctx is a normal stop, and the ping error is a result of it.
		}
		if !id.valid(time.Now()) {
			return fmt.Errorf("the identity expired and the server cannot be reached: %w", err)
		}
		wait := jitter(delay)
		logger.WarnContext(ctx, "cannot reach the server, and the client will try again", "error", err, "retry_in", wait)
		if !waitForRetry(ctx, wait) {
			return nil
		}
	}
}

// pingServer pings the server and takes the reconcile interval from the response.
func pingServer(ctx context.Context, client api.CertificateIssuerServiceClient, schedule *reconcileSchedule) error {
	ctx, cancel := context.WithTimeout(ctx, pingTimeout)
	defer cancel()
	res, err := client.Ping(ctx, &api.PingRequest{})
	if err != nil {
		return err
	}
	schedule.set(res.GetReconcileIntervalSeconds())
	return nil
}

// reconcileSchedule holds the time between two reconciles. The server sets it in the response of
// each ping. Before the first ping, it has the default.
type reconcileSchedule struct {
	mu       sync.Mutex
	interval time.Duration
	changed  chan struct{} // Has one value when the interval changed.
	kicks    chan struct{} // Has one value when an operator asked for a reconcile now.
	syncs    chan struct{} // Has one value when a new renewal stream asks for a reconcile.
}

func newReconcileSchedule() *reconcileSchedule {
	return &reconcileSchedule{
		interval: defaultReconcileInterval, changed: make(chan struct{}, 1), kicks: make(chan struct{}, 1),
		syncs: make(chan struct{}, 1),
	}
}

// sync asks for a reconcile after a new renewal stream. Many calls before the reconcile start
// make one, so a slow queue cannot build up goroutines.
func (r *reconcileSchedule) sync() {
	select {
	case r.syncs <- struct{}{}:
	default:
	}
}

// set uses the interval of the server. 0 means that the server did not tell, and the client keeps
// its value. The client does not trust a value outside the limits of the server.
func (r *reconcileSchedule) set(seconds int64) {
	if seconds == 0 {
		return
	}
	// Clamp the seconds first, so that a large value does not overflow the duration.
	interval := time.Duration(min(max(seconds, int64(minReconcileInterval/time.Second)), int64(maxReconcileInterval/time.Second))) * time.Second
	r.mu.Lock()
	defer r.mu.Unlock()
	if interval == r.interval {
		return
	}
	r.interval = interval
	select {
	case r.changed <- struct{}{}:
	default:
	}
}

func (r *reconcileSchedule) get() time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.interval
}

// run calls f after each interval until ctx ends. If the interval changes, the wait starts again
// with the new value. After a kick, run calls kick and starts the wait again.
func (r *reconcileSchedule) run(ctx context.Context, f, kick func()) {
	// The last tenth of the interval is random, so that machines that started together do not
	// reconcile together.
	next := func() time.Duration {
		d := r.get()
		return d - rand.N(d/10+1) //nolint:gosec // The jitter needs no crypto random.
	}
	timer := time.NewTimer(next())
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-r.changed:
			timer.Reset(next())
		case <-r.kicks:
			kick()
			timer.Reset(next())
		case <-timer.C:
			f()
			timer.Reset(next())
		}
	}
}

func watchRenewals(
	ctx context.Context,
	domains []string,
	client api.CertificateIssuerServiceClient,
	jobs, checks chan<- certReq,
	reconcile func(),
	connected prometheus.Gauge,
	log *slog.Logger,
) {
	delay := renewalReconnectFirst
	for ctx.Err() == nil {
		start := time.Now()
		subscribed, err := receiveRenewals(ctx, domains, client, jobs, checks, reconcile, connected, log)
		if ctx.Err() != nil {
			return
		}
		if err != nil && !errors.Is(err, io.EOF) {
			log.WarnContext(ctx, "the renewal stream stopped with an error", "error", err)
		}
		if subscribed && time.Since(start) >= renewalStableAfter {
			delay = renewalReconnectFirst // The stream worked, so the next try is fast.
		}
		if !waitForRetry(ctx, jitter(delay)) {
			return
		}
		delay = min(delay*2, renewalReconnectLongest)
	}
}

// receiveRenewals opens the stream and sends its events to the queues. A check request goes to
// checks, so that a long certificate request does not block it. It returns true if the server
// accepted the subscription.
func receiveRenewals(
	ctx context.Context,
	domains []string,
	client api.CertificateIssuerServiceClient,
	jobs, checks chan<- certReq,
	reconcile func(),
	connected prometheus.Gauge,
	log *slog.Logger,
) (bool, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stream, err := client.OnCertificateRenewal(ctx, &api.OnCertificateRenewalRequest{DnsNames: domains})
	if err != nil {
		return false, err
	}
	// The server sends the header after it has the subscription. A renewal after the header
	// comes as an event. A renewal before it is in the reconcile that starts now. The first
	// connection also reconciles, so that no renewal falls between a reconcile and the subscription.
	md, err := stream.Header()
	if md == nil && err == nil {
		// A rejected call can end with trailers only, and then Header returns no error.
		// Recv returns the status of the call.
		_, err = stream.Recv()
		if err == nil {
			err = errors.New("the server sent an event before the header")
		}
	}
	if err != nil {
		return false, err
	}
	reconcile()
	log.InfoContext(ctx, "waiting for renewal events")
	connected.Set(1)
	defer connected.Set(0)
	for {
		event, recvErr := stream.Recv()
		if recvErr != nil {
			return true, recvErr
		}
		queue := jobs
		if event.GetCheckId() != "" {
			queue = checks
		}
		select {
		case queue <- certReq{DNSName: event.GetDnsName(), Renewal: event.GetCheckId() == "", CheckID: event.GetCheckId()}:
		case <-ctx.Done():
			return true, ctx.Err()
		}
	}
}

func waitForRetry(ctx context.Context, delay time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(delay):
		return true
	}
}

// reconcileCertificates asks for each name. The server sends the certificate that it has now,
// and the storage writes it only if the serial number changed. Thus the client also gets a
// certificate that the server renewed early (ARI) or that came while the renewal stream was down.
func reconcileCertificates(ctx context.Context, domains []string, jobs chan<- certReq) {
	for _, domain := range domains {
		select {
		case jobs <- certReq{DNSName: domain}:
		case <-ctx.Done():
			return
		}
	}
}
