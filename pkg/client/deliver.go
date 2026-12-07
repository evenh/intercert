package client

import (
	"cmp"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
	"github.com/evenh/intercert/pkg/client/output"
	"github.com/evenh/intercert/pkg/config"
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

// certificate is a DNS name of the client with its outputs, hooks and check address.
type certificate struct {
	name    string
	outputs []output.Output
	hooks   []config.Hook
	check   string // The host:port address of the check. Empty if none.

	mu        sync.Mutex           // Two workers can get the same name at the same time.
	delivered *api.CertificateInfo // The certificate that the outputs have. Nil before the first delivery.
}

// delivery writes each certificate to its outputs and runs its hooks.
type delivery struct {
	certs   map[string]*certificate
	hookDir string // Holds the serial of the last certificate for which the hooks succeeded.
	log     *slog.Logger
	metrics *metrics
}

// newDelivery makes the outputs of all names in c. A name without outputs gets the default
// output: PEM files in the certificate directory.
func newDelivery(c *config.ClientConfig, m *metrics, logger *slog.Logger) (*delivery, error) {
	d := &delivery{
		certs: map[string]*certificate{}, hookDir: filepath.Join(c.Storage, "hooks"), log: logger, metrics: m,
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
	for _, name := range c.Domains {
		name = strings.ToLower(name)
		if _, ok := d.certs[name]; !ok {
			d.certs[name] = &certificate{name: name}
		}
	}
	for _, cert := range d.certs {
		file, err := fileName(cert.name)
		if err != nil {
			return nil, err
		}
		if len(cert.outputs) == 0 {
			base := filepath.Join(c.CertDir(), file)
			cert.outputs = []output.Output{output.NewPEM(base+".cer", base+".key")}
		}
	}
	return d, nil
}

// newCertificate makes the outputs of cc and makes sure that its hooks have a command.
func newCertificate(cc config.Certificate) (*certificate, error) {
	cert := &certificate{name: strings.ToLower(cc.Name), hooks: cc.Hooks, check: cc.Check}
	if cc.Check != "" {
		if _, _, err := net.SplitHostPort(cc.Check); err != nil {
			return nil, fmt.Errorf("certificate %s: the check address %q is not host:port", cc.Name, cc.Check)
		}
	}
	for i, fields := range cc.Outputs {
		typ, _ := fields["type"].(string)
		o, err := output.New(typ, withoutType(fields))
		if err != nil {
			return nil, fmt.Errorf("certificate %s, output %d: %w", cc.Name, i+1, err)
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

func withoutType(fields map[string]any) map[string]any {
	out := make(map[string]any, len(fields))
	for k, v := range fields {
		if k != "type" {
			out[k] = v
		}
	}
	return out
}

// names returns the sorted DNS names.
func (d *delivery) names() []string {
	names := make([]string, 0, len(d.certs))
	for name := range d.certs {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// deliver writes the certificate in response to all outputs of name. Then it runs the hooks if
// they did not succeed for this certificate before. Thus a failed hook runs again on the next
// reconcile, also after a restart. If an output fails, the hooks do not run.
func (d *delivery) deliver(ctx context.Context, name string, response *api.IssueCertResponse) error {
	cert, ok := d.certs[strings.ToLower(name)]
	if !ok {
		return fmt.Errorf("no configuration for %s", name)
	}
	b, err := bundle(cert.name, response)
	if err != nil {
		return err
	}
	cert.mu.Lock()
	defer cert.mu.Unlock()

	serial := b.Leaf().SerialNumber.Text(16) //nolint:mnd // Hexadecimal, as in tools.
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
	cert.delivered = tlscheck.Info(b.Leaf())
	d.metrics.expiry.WithLabelValues(cert.name).Set(float64(b.Leaf().NotAfter.Unix()))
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
	cert.mu.Lock()
	st.Delivered = cert.delivered
	cert.mu.Unlock()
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

// runHooks runs the hooks of cert in order, if they did not succeed for serial before. It stops
// at the first hook that fails.
func (d *delivery) runHooks(ctx context.Context, cert *certificate, serial string, env []string) error {
	if len(cert.hooks) == 0 {
		return nil
	}
	file, err := fileName(cert.name)
	if err != nil {
		return err
	}
	marker := filepath.Join(d.hookDir, file)
	if done, readErr := os.ReadFile(marker); readErr == nil && string(done) == serial {
		return nil
	}
	for i, h := range cert.hooks {
		hookCtx, cancel := context.WithTimeout(ctx, cmp.Or(h.Timeout, defaultHookTimeout))
		//nolint:gosec // The command comes from the local configuration file.
		cmd := exec.CommandContext(hookCtx, h.Command[0], h.Command[1:]...)
		cmd.Env = append(os.Environ(), env...)
		cmd.WaitDelay = hookWaitDelay
		out, runErr := cmd.CombinedOutput()
		cancel()
		// A hook can print secrets, so the output goes to the log only when the hook fails, and
		// only its start.
		log := d.log.With("dns_name", cert.name, "hook", i+1, "command", h.Command[0])
		if runErr != nil {
			d.metrics.hooks.WithLabelValues(cert.name, "error").Inc()
			log.WarnContext(ctx, "the hook failed, the client will run it again on the next reconcile",
				"error", runErr, "output", string(out[:min(len(out), maxHookOutput)]))
			return fmt.Errorf("hook %d of %s: %w", i+1, cert.name, runErr)
		}
		d.metrics.hooks.WithLabelValues(cert.name, "ok").Inc()
		log.InfoContext(ctx, "the hook succeeded")
	}
	if err = os.MkdirAll(d.hookDir, 0o700); err != nil {
		return fmt.Errorf("create the hook directory: %w", err)
	}
	if err = os.WriteFile(marker, []byte(serial), 0o600); err != nil {
		return fmt.Errorf("record the hooks of %s: %w", cert.name, err)
	}
	return nil
}

// bundle returns the certificate in response if it is valid now and for name.
func bundle(name string, response *api.IssueCertResponse) (output.Bundle, error) {
	pair, err := tls.X509KeyPair([]byte(response.GetCertificate()), []byte(response.GetPrivateKey()))
	if err != nil {
		return output.Bundle{}, fmt.Errorf("invalid certificate pair for %q: %w", name, err)
	}
	if err = pair.Leaf.VerifyHostname(name); err != nil {
		return output.Bundle{}, fmt.Errorf("certificate does not match %q: %w", name, err)
	}
	if now := time.Now(); now.Before(pair.Leaf.NotBefore) || !now.Before(pair.Leaf.NotAfter) {
		return output.Bundle{}, fmt.Errorf("certificate for %q is outside its validity period", name)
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
