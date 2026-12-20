package server

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/evenh/intercert/pkg/config"
	"github.com/evenh/intercert/pkg/store"
)

const (
	// notifyTimeout is the longest time of one post to the webhook.
	notifyTimeout = 5 * time.Second
	// notifyQueue is the number of messages that wait for the worker. A message that does not fit
	// is dropped, so a slow webhook never blocks an order or an enrollment.
	notifyQueue = 16
	// notifyRepeat is the shortest time between two messages for the same subject.
	notifyRepeat = 24 * time.Hour
	// expiryInterval is the time between two checks for certificates that expire. One replica runs
	// each check.
	expiryInterval = time.Hour
	// expiryLeftRatio is the part of the lifetime that is left when the message goes out. It is the
	// same limit as the alert IntercertCertificateExpiresSoon. The renewal starts at one third, so
	// a certificate that has less than 20% left was not renewed.
	expiryLeftRatio = 0.2
)

// Results of a notification, for the label of intercert_server_notifications_total.
const (
	notifySent    = "sent"
	notifyFailed  = "failed"
	notifyDropped = "dropped"
)

// notification is a message for the webhook. The kind and the subject make the claim in the
// database, so that the message goes out once for all replicas.
type notification struct {
	kind, subject, text string
}

// notifier sends messages to a Slack incoming webhook. A nil notifier does nothing.
type notifier struct {
	url     string // A secret. Never log it.
	baseURL string // The URL of the web UI, or empty.
	db      *sql.DB
	client  *http.Client
	queue   chan notification
	results *prometheus.CounterVec
	logger  *slog.Logger
}

// newNotifier reads the webhook URL from the file in cfg. If the path is empty, it returns nil.
func newNotifier(cfg *config.ServerConfig, db *sql.DB, logger *slog.Logger) (*notifier, error) {
	if cfg.SlackWebhookURLFile == "" {
		return nil, nil //nolint:nilnil // A nil notifier means that the messages are off.
	}
	data, err := os.ReadFile(cfg.SlackWebhookURLFile)
	if err != nil {
		return nil, fmt.Errorf("read the Slack webhook URL file: %w", err)
	}
	hook := strings.TrimSpace(string(data))
	if u, parseErr := url.Parse(hook); parseErr != nil || u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("the Slack webhook URL file %s must have an https URL", cfg.SlackWebhookURLFile)
	}
	return newNotifierFor(hook, cfg.OIDC.PublicURL, db, logger), nil
}

func newNotifierFor(hook, baseURL string, db *sql.DB, logger *slog.Logger) *notifier {
	results := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "intercert_server_notifications_total",
		Help: "Messages to the Slack webhook on this replica, by result: sent, failed or dropped.",
	}, []string{"result"})
	for _, r := range []string{notifySent, notifyFailed, notifyDropped} {
		results.WithLabelValues(r)
	}
	return &notifier{
		url: hook, baseURL: strings.TrimRight(baseURL, "/"), db: db, client: &http.Client{},
		queue: make(chan notification, notifyQueue), results: results, logger: logger.With("component", "notify"),
	}
}

// link returns a line with a link to a page of the web UI, or an empty text if the server does
// not know its URL.
func (n *notifier) link(path, label string) string {
	if n == nil || n.baseURL == "" {
		return ""
	}
	return fmt.Sprintf("\n<%s%s|%s>", n.baseURL, path, label)
}

// notify puts a message in the queue and returns at once. If the queue is full, it drops the message.
func (n *notifier) notify(msg notification) {
	if n == nil {
		return
	}
	select {
	case n.queue <- msg:
	default:
		n.results.WithLabelValues(notifyDropped).Inc()
		n.logger.Warn("dropped a notification, because the queue is full", "kind", msg.kind, "subject", msg.subject)
	}
}

// enqueue puts a message in the queue and waits if the queue is full. Only the hourly sweep uses it,
// because the sweep is not on a request path. If ctx is done, it drops the message.
func (n *notifier) enqueue(ctx context.Context, msg notification) {
	if n == nil {
		return
	}
	select {
	case n.queue <- msg:
	case <-ctx.Done():
	}
}

// run sends the queued messages until ctx is done.
func (n *notifier) run(ctx context.Context) {
	if n == nil {
		return
	}
	for {
		select {
		case <-ctx.Done():
			return
		case msg := <-n.queue:
			n.deliver(ctx, msg)
		}
	}
}

// deliver claims the message in the database and posts it. If the post fails, it releases the claim,
// so that the next event tries again.
func (n *notifier) deliver(ctx context.Context, msg notification) {
	claimed, err := store.ClaimNotification(ctx, n.db, msg.kind, msg.subject, notifyRepeat)
	if err != nil {
		n.results.WithLabelValues(notifyFailed).Inc()
		n.logger.WarnContext(ctx, "cannot claim the notification", "kind", msg.kind, "subject", msg.subject, "error", err)
		return
	}
	if !claimed {
		return
	}
	if err = n.post(ctx, msg.text); err != nil {
		n.results.WithLabelValues(notifyFailed).Inc()
		n.logger.WarnContext(ctx, "cannot post the notification", "kind", msg.kind, "subject", msg.subject, "error", err)
		if relErr := store.ReleaseNotification(context.WithoutCancel(ctx), n.db, msg.kind, msg.subject); relErr != nil {
			n.logger.WarnContext(ctx, "cannot release the notification", "error", relErr)
		}
		return
	}
	n.results.WithLabelValues(notifySent).Inc()
}

// post sends text to the webhook. The errors have no URL, because the URL is a secret.
func (n *notifier) post(ctx context.Context, text string) error {
	body, err := json.Marshal(map[string]string{"text": text})
	if err != nil {
		return fmt.Errorf("encode the message: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, notifyTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.url, bytes.NewReader(body))
	if err != nil {
		return errors.New("make the request")
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := n.client.Do(req)
	if err != nil {
		if urlErr, ok := errors.AsType[*url.Error](err); ok {
			err = urlErr.Err // The url.Error has the URL.
		}
		return fmt.Errorf("post to the webhook: %w", err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode/100 != 2 {
		return fmt.Errorf("the webhook answered with status %d", res.StatusCode)
	}
	return nil
}

// slackText escapes the characters that Slack reads as markup.
func slackText(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

// orderFailedMessage tells that an order failed and that the name waits.
func (n *notifier) orderFailedMessage(p store.ACMEPause) notification {
	text := fmt.Sprintf(":warning: The ACME order for *%s* failed. Orders for this name wait until %s (failure %d).\nError: %s%s",
		slackText(p.DNSName), p.Until.UTC().Format(timeLayout), p.Failures, slackText(clip(p.Reason)),
		n.link("/insights", "Insights"))
	return notification{kind: store.NotifyOrderFailed, subject: p.DNSName, text: text}
}

// enrolledMessage tells that a machine waits for an administrator. The key is the name of the
// enrollment key, never the key.
func (n *notifier) enrolledMessage(m store.Machine) notification {
	key := "none"
	if m.EnrollmentKey != "" {
		key = slackText(m.EnrollmentKey)
	}
	text := fmt.Sprintf(":bust_in_silhouette: The machine *%s* (ID %s) waits for approval. Enrollment key: %s.%s",
		slackText(m.Hostname), shortID(m.ID), key, n.link("/machines/"+url.PathEscape(m.ID), "Machine"))
	return notification{kind: store.NotifyEnrolled, subject: m.ID, text: text}
}

// shortID returns the first 12 characters of a machine ID.
func shortID(id string) string {
	return id[:min(len(id), 12)]
}

// expiringMessage tells that a certificate has less than expiryLeftRatio of its lifetime left.
func (n *notifier) expiringMessage(name string, notAfter time.Time) notification {
	state := "expires " + notAfter.UTC().Format(timeLayout)
	if time.Now().After(notAfter) {
		state = "expired " + notAfter.UTC().Format(timeLayout)
	}
	text := fmt.Sprintf(":hourglass_flowing_sand: The certificate of *%s* %s, and the server did not renew it.%s",
		slackText(name), state, n.link("/certificates", "Certificates"))
	return notification{kind: store.NotifyExpiring, subject: name, text: text}
}

// checkExpiry queues a message for each allowed name whose certificate has less than
// expiryLeftRatio of its lifetime left.
func (n *notifier) checkExpiry(ctx context.Context, certificate certificateFunc) error {
	names, err := store.ListNames(ctx, n.db)
	if err != nil {
		return fmt.Errorf("list the names: %w", err)
	}
	for _, a := range allowedCertificates(ctx, names, certificate) {
		if a.cert == nil {
			continue // The alert IntercertCertificateMissing covers a missing certificate.
		}
		lifetime := a.cert.NotAfter.Sub(a.cert.NotBefore)
		// Skip a name that skipUnusedRenewal does not renew on purpose.
		used, useErr := store.NameInUse(ctx, n.db, strings.ToLower(a.name), time.Now().Add(-unusedAfter))
		if useErr != nil {
			return useErr
		}
		if !used {
			continue
		}
		if float64(time.Until(a.cert.NotAfter)) < expiryLeftRatio*float64(lifetime) {
			n.enqueue(ctx, n.expiringMessage(a.name, a.cert.NotAfter))
		}
	}
	return nil
}

// resend queues again the messages for each machine that still waits for approval and each name
// that still waits after a failed order. A queue that was full or a stop of the server can lose
// such a message, and the client does not enroll again. The claim of 24 hours removes duplicates.
func (n *notifier) resend(ctx context.Context) error {
	machines, err := store.ListMachines(ctx, n.db)
	if err != nil {
		return fmt.Errorf("list the machines: %w", err)
	}
	for _, m := range machines {
		if m.State == store.MachinePending {
			n.enqueue(ctx, n.enrolledMessage(m))
		}
	}
	pauses, err := store.ListACMEPauses(ctx, n.db)
	if err != nil {
		return fmt.Errorf("list the pauses: %w", err)
	}
	for _, p := range pauses {
		n.enqueue(ctx, n.orderFailedMessage(p))
	}
	return nil
}

// watchExpiry runs checkExpiry and resend at start and then each hour, until ctx is done. All replicas call
// it, and the claim of the check lets only one replica work in each period.
func (n *notifier) watchExpiry(ctx context.Context, certificate certificateFunc) {
	if n == nil {
		return
	}
	ticker := time.NewTicker(expiryInterval)
	defer ticker.Stop()
	for {
		// The period is a little shorter than the interval, so a replica with a later tick is not late.
		due, err := store.ClaimNotification(ctx, n.db, store.NotifyExpiryCheck, "", expiryInterval-time.Minute)
		if err == nil && due {
			err = errors.Join(n.checkExpiry(ctx, certificate), n.resend(ctx))
		}
		if err != nil && ctx.Err() == nil {
			n.logger.WarnContext(ctx, "cannot check the expiry of the certificates", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
