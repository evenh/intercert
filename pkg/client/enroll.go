package client

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"slices"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
	"github.com/evenh/intercert/pkg/config"
)

const (
	// rpcTimeout is the deadline of each enrollment call.
	rpcTimeout = 30 * time.Second
	// enrollPollFirst and enrollPollLongest limit the time between two calls of GetEnrollment while
	// the machine is pending.
	enrollPollFirst   = 5 * time.Second
	enrollPollLongest = 30 * time.Second
	// identityRetryInterval is the time before the client tries to renew its identity again.
	identityRetryInterval = time.Hour
	// identityRecheck is the longest sleep of the identity renewal. A timer does not count the
	// time that the machine is suspended, so the client reads the wall clock again at this interval.
	identityRecheck = time.Hour
)

// ensureIdentity enrolls the machine if it has no valid identity, and waits until the server
// approves it. Otherwise it logs that the machine is enrolled.
func ensureIdentity(ctx context.Context, cfg *config.ClientConfig, names []string, id *machineIdentity, userAgent string, logger *slog.Logger) error {
	if id.valid(time.Now()) {
		logger.InfoContext(ctx, "already enrolled", id.attrs()...)
		return nil
	}
	enrollmentKey, err := readEnrollmentKey(ctx, cfg.EnrollmentKeyFile, logger)
	if err != nil {
		return err
	}
	hostname, err := os.Hostname()
	if err != nil {
		return fmt.Errorf("read the hostname: %w", err)
	}
	conn, err := dial(cfg, id, userAgent, logger)
	if err != nil {
		return err
	}
	defer conn.Close()
	return enrollUntilAccepted(ctx, api.NewEnrollmentServiceClient(conn), id, enrollment{
		hostname: hostname, key: enrollmentKey, dnsNames: names,
	}, logger)
}

// enrollUntilAccepted calls enroll until the server approves the machine or ctx is done. The
// client does not exit, because the service manager will start it again and again, and each start
// will add an audit entry.
//   - If the server refuses the machine, the client logs an error and asks again after identityRecheck.
//   - If the server does not accept the enrollment key, the client enrolls again without the key.
//     The key can be expired or deleted after the first enrollment. An approved machine stays
//     approved on the server, so it gets its identity again without the key, unless the policy
//     denies the machine without a key. The client then asks again after identityRecheck.
//   - If the server cannot be reached, the client tries again with a backoff.
func enrollUntilAccepted(ctx context.Context, client api.EnrollmentServiceClient, id *machineIdentity, e enrollment, logger *slog.Logger) error {
	delay := renewalReconnectFirst
	for {
		err := enroll(ctx, client, id, e, logger)
		if err == nil || ctx.Err() != nil {
			return err
		}
		wait := jitter(delay)
		switch _, isStatus := status.FromError(err); {
		case status.Code(err) == codes.Unauthenticated && e.key != "":
			logger.WarnContext(ctx, "the server does not accept the enrollment key, and the client will enroll without it",
				"machine_id", id.id, "error", err)
			e.key = ""
			continue
		case errors.Is(err, errRefused) || final(err):
			wait = identityRecheck
			logger.ErrorContext(ctx, "the server refused the machine, and the client will ask again later",
				"machine_id", id.id, "error", err, "retry_in", wait)
		case isStatus:
			delay = min(delay*2, startRetryLongest)
			logger.WarnContext(ctx, "cannot enroll, and the client will try again", "machine_id", id.id, "error", err, "retry_in", wait)
		default:
			return err
		}
		if !waitForRetry(ctx, wait) {
			return ctx.Err()
		}
	}
}

// readEnrollmentKey returns the key in path, or "" if path is empty or the file does not exist.
// If the file does not exist, it logs a warning.
func readEnrollmentKey(ctx context.Context, path string, logger *slog.Logger) (string, error) {
	if path == "" {
		return "", nil
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		// The docs tell to remove the key file after the enrollment.
		logger.WarnContext(ctx, "the enrollment key file does not exist, and the client enrolls without a key", "path", path)
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read the enrollment key: %w", err)
	}
	return strings.TrimSpace(string(data)), nil
}

// enrollment is what the machine sends when it enrolls.
type enrollment struct {
	hostname string
	key      string // The enrollment key. Empty if none.
	dnsNames []string
}

// errRefused tells that the server denied or revoked the machine.
var errRefused = errors.New("the server refused the machine")

// enroll sends an enrollment for id. While the machine is pending, it asks the server again
// with exponential backoff. When the server approves the machine, enroll stores the identity.
func enroll(ctx context.Context, client api.EnrollmentServiceClient, id *machineIdentity, e enrollment, logger *slog.Logger) error {
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: e.hostname}}, id.key)
	if err != nil {
		return fmt.Errorf("make the CSR: %w", err)
	}
	enrollCtx := ctx
	if e.key != "" {
		enrollCtx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+e.key)
	}
	logger.InfoContext(ctx, "enrolling the machine", "machine_id", id.id, "hostname", e.hostname, "enrollment_key", e.key != "")
	res, err := withTimeout(enrollCtx, func(ctx context.Context) (*api.Enrollment, error) {
		r, enrollErr := client.Enroll(ctx, &api.EnrollRequest{Csr: csr, Hostname: e.hostname, DnsNames: e.dnsNames})
		return r.GetEnrollment(), enrollErr
	})
	if err != nil {
		return fmt.Errorf("enroll: %w", err)
	}

	delay := enrollPollFirst
	for res.GetState() == api.EnrollmentState_ENROLLMENT_STATE_PENDING {
		logger.InfoContext(ctx, "waiting for an administrator to approve the machine", "machine_id", id.id, "retry_in", delay)
		if !waitForRetry(ctx, delay) {
			return ctx.Err()
		}
		delay = min(delay*2, enrollPollLongest)
		next, getErr := withTimeout(ctx, func(ctx context.Context) (*api.Enrollment, error) {
			r, getErr := client.GetEnrollment(ctx, &api.GetEnrollmentRequest{MachineId: id.id})
			return r.GetEnrollment(), getErr
		})
		if final(getErr) {
			return fmt.Errorf("get the enrollment of machine %s: %w", id.id, getErr)
		}
		if getErr != nil {
			logger.WarnContext(ctx, "cannot get the enrollment", "machine_id", id.id, "error", getErr)
			continue
		}
		res = next
	}

	if res.GetState() != api.EnrollmentState_ENROLLMENT_STATE_APPROVED {
		return fmt.Errorf("the server refused machine %s with the state %s: %w", id.id, res.GetState(), errRefused)
	}
	if err = id.setCertificate(res.GetIdentityCertificate()); err != nil {
		return err
	}
	logger.InfoContext(ctx, "the server approved the machine", id.attrs()...)
	return nil
}

// final reports whether err tells that the enrollment cannot continue, for example because an
// administrator deleted the pending machine. Another try gives the same result.
func final(err error) bool {
	return slices.Contains([]codes.Code{codes.NotFound, codes.PermissionDenied, codes.Unauthenticated, codes.InvalidArgument}, status.Code(err))
}

// minIdentityRetry is the shortest wait before a new try to renew the identity. It also applies
// after a successful renewal, so that a machine clock that is ahead of the server cannot make the
// client renew again and again.
const minIdentityRetry = time.Minute

// renewIdentity renews the identity certificate at 2/3 of its lifetime until ctx is canceled. If
// a renewal fails, it tries again after a tenth of the remaining lifetime, but not later than
// identityRetryInterval. If the identity expires, it returns an error, because each call of the
// client fails then. The service manager starts the client again, and the machine enrolls again
// without the key if the server does not accept it. The expired identity sends no certificate in the
// handshake, and the machine keeps its key and its machine ID.
func renewIdentity(ctx context.Context, client api.EnrollmentServiceClient, id *machineIdentity, logger *slog.Logger) error {
	var earliest time.Time // The end of the wait after the last renewal.
	for {
		if wait := max(time.Until(id.renewAt()), time.Until(earliest)); wait > 0 {
			if !waitForRetry(ctx, min(wait, identityRecheck)) {
				return nil
			}
			continue // Read the wall clock again.
		}
		res, err := withTimeout(ctx, func(ctx context.Context) (*api.RenewIdentityResponse, error) {
			return client.RenewIdentity(ctx, &api.RenewIdentityRequest{})
		})
		if err == nil {
			err = id.setCertificate(res.GetIdentityCertificate())
		}
		if err == nil {
			logger.InfoContext(ctx, "renewed the identity", id.attrs()...)
			earliest = time.Now().Add(minIdentityRetry)
			continue
		}
		remaining := time.Until(id.cert.Load().Leaf.NotAfter)
		if remaining <= 0 {
			return fmt.Errorf("the identity expired and the renewal failed: %w", err)
		}
		retry := min(identityRetryInterval, max(remaining/10, minIdentityRetry))
		logger.WarnContext(ctx, "cannot renew the identity", "machine_id", id.id, "error", err, "retry_in", retry)
		if !waitForRetry(ctx, retry) {
			return nil
		}
	}
}

// attrs returns the log attributes of the identity: the machine ID, the end of validity and the
// identity CA that signed it. The CA shows who controls the server.
func (id *machineIdentity) attrs() []any {
	leaf := id.cert.Load().Leaf
	return []any{
		"machine_id", id.id, "not_after", leaf.NotAfter,
		"identity_ca", leaf.Issuer.String(), "identity_ca_key_id", hex.EncodeToString(leaf.AuthorityKeyId),
	}
}

func withTimeout[T any](ctx context.Context, call func(context.Context) (T, error)) (T, error) {
	ctx, cancel := context.WithTimeout(ctx, rpcTimeout)
	defer cancel()
	return call(ctx)
}
