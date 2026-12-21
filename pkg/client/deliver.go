package client

import (
	"cmp"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
	"github.com/evenh/intercert/pkg/client/output"
	"github.com/evenh/intercert/pkg/config"
	"github.com/evenh/intercert/pkg/identity"
	"github.com/evenh/intercert/pkg/tlscheck"
)

const (
	// defaultHookTimeout applies to a hook without a timeout.
	defaultHookTimeout = time.Minute
	// hookWaitDelay is the time that a hook has to close its output after the client stops it.
	hookWaitDelay = 5 * time.Second
	// maxHookOutput is the number of bytes of the output of a failed hook that go to the log.
	maxHookOutput = 1024
)

// settleDelays returns the waits between the checks after a delivery. A web server can need some
// time to load the new certificate after a reload, so the first check can still show the old one.
func settleDelays() []time.Duration {
	return []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second}
}

// certificate is a DNS name of the client with its outputs, hooks and check address.
type certificate struct {
	name    string
	file    string // The base of the file names. See fileName.
	outputs []output.Output
	hooks   []config.Hook
	check   string // The host:port address of the check. Empty if none.

	mu        sync.Mutex                          // Two workers can get the same name at the same time.
	delivered atomic.Pointer[api.CertificateInfo] // The certificate that the outputs have. Nil before the first delivery.
}

// delivery writes each certificate to its outputs and runs its hooks.
type delivery struct {
	certs   map[string]*certificate
	hookDir string // Holds the serial of the last certificate for which the hooks succeeded.
	log     *slog.Logger
	metrics *metrics
	settle  []time.Duration // The waits of settledStatus. Empty means no new checks.
}

// newDelivery makes the outputs of all names in c.
func newDelivery(c *config.ClientConfig, m *metrics, logger *slog.Logger) (*delivery, error) {
	d := &delivery{
		certs: map[string]*certificate{}, hookDir: filepath.Join(c.Storage, "hooks"), log: logger, metrics: m,
		settle: settleDelays(),
	}
	for _, cc := range c.Certificates {
		cert, err := newCertificate(cc)
		if err != nil {
			return nil, err
		}
		if _, ok := d.certs[cert.name]; ok {
			return nil, fmt.Errorf("certificate %s is in the configuration two times", cc.Name)
		}
		d.certs[cert.name] = cert
	}
	if len(d.certs) > config.MaxNames {
		return nil, fmt.Errorf("the configuration has %d certificates, and the server accepts at most %d", len(d.certs), config.MaxNames)
	}
	return d, nil
}

// newCertificate makes the outputs of cc and makes sure that its hooks have a command.
func newCertificate(cc config.Certificate) (*certificate, error) {
	file, err := fileName(cc.Name)
	if err != nil {
		return nil, err
	}
	name := config.NormalizeName(cc.Name)
	if !config.ValidDNSName(name) {
		return nil, fmt.Errorf("certificate %s: not a DNS name that the server supports", cc.Name)
	}
	cert := &certificate{name: name, file: file, hooks: cc.Hooks, check: cc.Check}
	if len(cc.Outputs) == 0 {
		return nil, fmt.Errorf("certificate %s has no outputs", cc.Name)
	}
	if cc.Check != "" {
		if _, _, err = net.SplitHostPort(cc.Check); err != nil {
			return nil, fmt.Errorf("certificate %s: the check address %q is not host:port", cc.Name, cc.Check)
		}
	}
	for i, fields := range cc.Outputs {
		typ, _ := fields["type"].(string)
		fields = maps.Clone(fields)
		delete(fields, "type")
		o, newErr := output.New(typ, fields)
		if newErr != nil {
			return nil, fmt.Errorf("certificate %s, output %d: %w", cc.Name, i+1, newErr)
		}
		cert.outputs = append(cert.outputs, o)
	}
	for i, h := range cc.Hooks {
		if len(h.Command) == 0 {
			return nil, fmt.Errorf("certificate %s, hook %d: the command is empty", cc.Name, i+1)
		}
	}
	return cert, nil
}

// names returns the sorted DNS names.
func (d *delivery) names() []string {
	return slices.Sorted(maps.Keys(d.certs))
}

// deliver writes the certificate in response to all outputs of name. Then it runs the hooks if
// they did not succeed for this certificate before. Thus a failed hook runs again on the next
// reconcile, also after a restart. If an output fails, the hooks do not run.
func (d *delivery) deliver(ctx context.Context, name string, response *api.IssueCertResponse) error {
	cert, ok := d.certs[config.NormalizeName(name)]
	if !ok {
		return fmt.Errorf("no configuration for %s", name)
	}
	b, err := bundle(cert.name, response)
	if err != nil {
		return err
	}
	cert.mu.Lock()
	defer cert.mu.Unlock()

	info := tlscheck.Info(b.Leaf())
	serial := info.GetSerial()
	// Four workers can hold the same name, so a late response can be older than a newer
	// delivery. The same serial is not older, so it runs as before.
	if old := cert.delivered.Load(); old != nil && old.GetSerial() != serial &&
		b.Leaf().NotBefore.Unix() < old.GetNotBefore() {
		d.log.InfoContext(ctx, "ignored a certificate that is older than the delivered one", "dns_name", cert.name, "serial", serial)
		return nil
	}
	env := []string{
		"INTERCERT_NAME=" + cert.name,
		"INTERCERT_SERIAL=" + serial,
		"INTERCERT_THUMBPRINT=" + b.Thumbprint(),
		"INTERCERT_NOT_AFTER=" + b.Leaf().NotAfter.UTC().Format(time.RFC3339),
	}
	var errs []error
	changed := false
	for _, o := range cert.outputs {
		c, oEnv, writeErr := o.Write(b)
		changed = changed || c
		env = append(env, oEnv...)
		errs = append(errs, writeErr)
	}
	if changed {
		d.log.InfoContext(ctx, "wrote the certificate", "dns_name", cert.name, "serial", serial)
	}
	if err = errors.Join(errs...); err != nil {
		return fmt.Errorf("write the certificate for %s: %w", cert.name, err)
	}
	cert.delivered.Store(info)
	d.metrics.expiry.WithLabelValues(cert.name).Set(float64(b.Leaf().NotAfter.Unix()))
	d.metrics.start.WithLabelValues(cert.name).Set(float64(b.Leaf().NotBefore.Unix()))
	if err = d.runHooks(ctx, cert, serial, env); err != nil {
		return err
	}
	d.metrics.lastSuccess.SetToCurrentTime()
	return nil
}

// status returns the state of the certificate for name. If the certificate has a check address,
// status connects to it and adds the certificate that the address shows.
func (d *delivery) status(ctx context.Context, name string) *api.CertificateStatus {
	st := &api.CertificateStatus{DnsName: name}
	cert, ok := d.certs[strings.ToLower(name)]
	if !ok {
		st.CheckError = "the client has no configuration for " + name
		return st
	}
	st.Delivered = cert.delivered.Load()
	if cert.check == "" {
		return st
	}
	st.CheckAddress = cert.check
	if _, leaf, err := tlscheck.Presented(ctx, cert.check, tlscheck.ServerName(cert.name)); err != nil {
		st.CheckError = err.Error()
	} else {
		st.Served = tlscheck.Info(leaf)
	}
	return st
}

// settledStatus returns the status of name after a delivery. If the check address shows another
// certificate than the delivered certificate, it checks again after each wait of d.settle, and
// it returns the last result. Thus a web server that loads the certificate slowly does not show
// as outdated. A failed check does not wait, because a closed port does not become a
// certificate in a few seconds. The next reconcile checks again.
func (d *delivery) settledStatus(ctx context.Context, name string) *api.CertificateStatus {
	st := d.status(ctx, name)
	for _, wait := range d.settle {
		if st.GetCheckAddress() == "" || st.GetDelivered() == nil || st.GetCheckError() != "" ||
			st.GetServed().GetSha256() == st.GetDelivered().GetSha256() {
			break
		}
		if !waitForRetry(ctx, wait) {
			break
		}
		st = d.status(ctx, name)
	}
	return st
}

// runHooks runs the hooks of cert in order, if they did not succeed for serial before. It stops
// at the first hook that fails.
func (d *delivery) runHooks(ctx context.Context, cert *certificate, serial string, env []string) error {
	if len(cert.hooks) == 0 {
		return nil
	}
	marker := filepath.Join(d.hookDir, cert.file)
	// The marker has the serial and the hooks. A new or changed hook runs for the same serial.
	want := serial + " " + hooksID(cert.hooks)
	if done, readErr := os.ReadFile(marker); readErr == nil && string(done) == want {
		return nil
	}
	for i, h := range cert.hooks {
		hookCtx, cancel := context.WithTimeout(ctx, cmp.Or(h.Timeout, defaultHookTimeout))
		//nolint:gosec // The command comes from the local configuration file.
		cmd := exec.CommandContext(hookCtx, h.Command[0], h.Command[1:]...)
		cmd.Env = append(os.Environ(), env...)
		cmd.WaitDelay = hookWaitDelay
		killTree(cmd)
		out, runErr := cmd.CombinedOutput()
		cancel()
		// A hook can print secrets, so the output goes to the log only when the hook fails, and
		// only its start.
		log := d.log.With("dns_name", cert.name, "hook", i+1, "command", h.Command[0])
		if runErr != nil {
			d.metrics.hooks.WithLabelValues(cert.name, "error").Inc()
			log.WarnContext(ctx, "the hook failed, the client will run it again",
				"error", runErr, "output", string(out[:min(len(out), maxHookOutput)]))
			return fmt.Errorf("hook %d of %s: %w", i+1, cert.name, runErr)
		}
		d.metrics.hooks.WithLabelValues(cert.name, "ok").Inc()
		log.InfoContext(ctx, "the hook succeeded")
	}
	if err := identity.WriteFileAtomic(marker, []byte(want)); err != nil {
		return fmt.Errorf("record the hooks of %s: %w", cert.name, err)
	}
	return nil
}

// hooksID returns a short ID of the commands and the time limits of the hooks.
func hooksID(hooks []config.Hook) string {
	h := sha256.New()
	for _, hook := range hooks {
		_, _ = fmt.Fprintf(h, "%q %s\n", hook.Command, hook.Timeout)
	}
	return hex.EncodeToString(h.Sum(nil)[:8])
}

// bundle returns the certificate in response if it is not expired and is valid for name.
func bundle(name string, response *api.IssueCertResponse) (output.Bundle, error) {
	pair, err := tls.X509KeyPair([]byte(response.GetCertificate()), []byte(response.GetPrivateKey()))
	if err != nil {
		return output.Bundle{}, fmt.Errorf("invalid certificate pair for %q: %w", name, err)
	}
	if err = pair.Leaf.VerifyHostname(name); err != nil {
		return output.Bundle{}, fmt.Errorf("certificate does not match %q: %w", name, err)
	}
	// The client does not check NotBefore. A machine clock that is some hours behind must not
	// stop the delivery and let the old certificate expire.
	if !time.Now().Before(pair.Leaf.NotAfter) {
		return output.Bundle{}, fmt.Errorf("certificate for %q expired at %s", name, pair.Leaf.NotAfter)
	}
	b := output.Bundle{Name: name, Chain: []*x509.Certificate{pair.Leaf}}
	for _, der := range pair.Certificate[1:] {
		c, parseErr := x509.ParseCertificate(der)
		if parseErr != nil {
			return output.Bundle{}, fmt.Errorf("parse the chain of %q: %w", name, parseErr)
		}
		b.Chain = append(b.Chain, c)
	}
	key, ok := pair.PrivateKey.(crypto.Signer)
	if !ok {
		return output.Bundle{}, fmt.Errorf("the private key of %q cannot sign", name)
	}
	b.Key = key
	return b, nil
}

// wildcardFilePrefix replaces "*." in the file name of a wildcard certificate, because Windows
// does not allow "*" in file names. The prefix is the same as in CertMagic.
const wildcardFilePrefix = "wildcard_."

// fileName returns the base of the file names for the DNS name.
func fileName(dnsName string) (string, error) {
	name := strings.ToLower(dnsName)
	if rest, wildcard := strings.CutPrefix(name, "*."); wildcard {
		name = wildcardFilePrefix + rest
	}
	if name == "" || strings.ContainsAny(name, "*/\\:\x00") || !filepath.IsLocal(name) {
		return "", fmt.Errorf("invalid certificate name %q", dnsName)
	}
	return name, nil
}
