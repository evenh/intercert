package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/prometheus/client_golang/prometheus"
)

// certFileReloadInterval is the time between two reads of the server certificate files.
const certFileReloadInterval = time.Minute

// fileCertificate is a server certificate from PEM files that another tool renews, for example
// cert-manager. It reads the files again at an interval.
// ponytail: polling, not fsnotify. fsnotify does not see the symlink swap of a Kubernetes Secret
// volume.
type fileCertificate struct {
	certFile, keyFile string
	logger            *slog.Logger

	mu              sync.RWMutex
	cert            *tls.Certificate
	certPEM, keyPEM []byte
}

func newFileCertificate(certFile, keyFile string, logger *slog.Logger) (*fileCertificate, error) {
	f := &fileCertificate{certFile: certFile, keyFile: keyFile, logger: logger}
	if _, err := f.reload(); err != nil {
		return nil, err
	}
	return f, nil
}

// reload reads the files. If the content changed and the new pair is valid and has not expired,
// it replaces the current certificate and returns true. Otherwise it keeps the current one.
func (f *fileCertificate) reload() (bool, error) {
	certPEM, err := os.ReadFile(f.certFile)
	if err != nil {
		return false, fmt.Errorf("read the server certificate: %w", err)
	}
	keyPEM, err := os.ReadFile(f.keyFile)
	if err != nil {
		return false, fmt.Errorf("read the server key: %w", err)
	}
	f.mu.RLock()
	same := bytes.Equal(certPEM, f.certPEM) && bytes.Equal(keyPEM, f.keyPEM)
	f.mu.RUnlock()
	if same {
		return false, nil
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return false, fmt.Errorf("parse the server certificate in %s: %w", f.certFile, err)
	}
	if notAfter := cert.Leaf.NotAfter; !notAfter.After(time.Now()) {
		return false, fmt.Errorf("the server certificate in %s expired at %s", f.certFile, notAfter.UTC().Format(time.RFC3339))
	}
	f.mu.Lock()
	f.cert, f.certPEM, f.keyPEM = &cert, certPEM, keyPEM
	f.mu.Unlock()
	return true, nil
}

// run reads the files at each interval until ctx is canceled.
func (f *fileCertificate) run(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			changed, err := f.reload()
			switch {
			case err != nil:
				f.logger.WarnContext(ctx, "cannot reload the server certificate, the current one stays", "error", err)
			case changed:
				f.logger.InfoContext(ctx, "loaded a new server certificate", "not_after", f.current().Leaf.NotAfter)
			}
		}
	}
}

func (f *fileCertificate) current() *tls.Certificate {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.cert
}

// collector returns the metric of the expiry of the current server certificate.
func (f *fileCertificate) collector() prometheus.Collector {
	return prometheus.NewGaugeFunc(prometheus.GaugeOpts{
		Name: "intercert_server_certificate_expiry_timestamp_seconds",
		Help: "End of validity of the server certificate from the certificate file.",
	}, func() float64 { return float64(f.current().Leaf.NotAfter.Unix()) })
}

// getCertificate is the tls.Config.GetCertificate function.
func (f *fileCertificate) getCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return f.current(), nil
}

// certificateValidAt reports whether cert has a leaf that is valid at now.
func certificateValidAt(cert *tls.Certificate, now time.Time) bool {
	return cert != nil && cert.Leaf != nil && !now.Before(cert.Leaf.NotBefore) && now.Before(cert.Leaf.NotAfter)
}

// hasValidCertificate reports whether the cache has a certificate for name that is valid at now.
func hasValidCertificate(cache *certmagic.Cache, name string, now time.Time) bool {
	for _, cert := range cache.AllMatchingCertificates(name) {
		if certificateValidAt(&cert.Certificate, now) {
			return true
		}
	}
	return false
}
