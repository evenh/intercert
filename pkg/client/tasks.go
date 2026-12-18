package client

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
)

const (
	renewalReconnectDelay = 5 * time.Second
)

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
}

func newReconcileSchedule() *reconcileSchedule {
	return &reconcileSchedule{interval: defaultReconcileInterval, changed: make(chan struct{}, 1)}
}

// set uses the interval of the server. 0 means that the server did not tell, and the client keeps
// its value. The client does not trust a value outside the limits of the server.
func (r *reconcileSchedule) set(seconds int64) {
	if r == nil || seconds == 0 {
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
// with the new value.
func (r *reconcileSchedule) run(ctx context.Context, f func()) {
	timer := time.NewTimer(r.get())
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-r.changed:
			timer.Reset(r.get())
		case <-timer.C:
			f()
			timer.Reset(r.get())
		}
	}
}

func watchRenewals(
	ctx context.Context,
	domains []string,
	client api.CertificateIssuerServiceClient,
	jobs chan<- certReq,
	connected prometheus.Gauge,
	log *slog.Logger,
) {
	for reconnect := false; ctx.Err() == nil; reconnect = true {
		err := receiveRenewals(ctx, domains, reconnect, client, jobs, connected, log)
		if ctx.Err() != nil {
			return
		}
		if err != nil && !errors.Is(err, io.EOF) {
			log.WarnContext(ctx, "the renewal stream stopped with an error", "error", err)
		}
		if !waitForRetry(ctx, renewalReconnectDelay) {
			return
		}
	}
}

func receiveRenewals(
	ctx context.Context,
	domains []string,
	reconnect bool,
	client api.CertificateIssuerServiceClient,
	jobs chan<- certReq,
	connected prometheus.Gauge,
	log *slog.Logger,
) error {
	parent := ctx // The reconcile of a new connection must not stop when this stream ends.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stream, err := client.OnCertificateRenewal(ctx, &api.OnCertificateRenewalRequest{DnsNames: domains})
	if err != nil {
		return err
	}
	// The server sends the header after it has the subscription. A renewal after the header
	// comes as an event. A renewal before it is in the reconcile of a new connection.
	if _, err = stream.Header(); err != nil {
		return err
	}
	if reconnect {
		go reconcileCertificates(parent, domains, jobs)
	}
	log.InfoContext(ctx, "waiting for renewal events")
	connected.Set(1)
	defer connected.Set(0)
	for {
		event, recvErr := stream.Recv()
		if recvErr != nil {
			return recvErr
		}
		select {
		case jobs <- certReq{DNSName: event.GetDnsName(), Renewal: event.GetCheckId() == "", CheckID: event.GetCheckId()}:
		case <-ctx.Done():
			return ctx.Err()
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
