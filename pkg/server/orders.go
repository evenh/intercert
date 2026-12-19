package server

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"fmt"
	"log/slog"
	"time"

	"github.com/caddyserver/certmagic"

	"github.com/evenh/intercert/pkg/store"
	"github.com/evenh/intercert/pkg/tlscheck"
)

// The CertMagic events that the server uses. eventObtaining starts an order, and eventObtained
// or eventFailed ends it.
const (
	eventObtaining = "cert_obtaining"
	eventObtained  = "cert_obtained"
	eventFailed    = "cert_failed"
)

// orderEvent returns the name and the renewal flag from the data of a CertMagic event.
func orderEvent(data map[string]any) (string, bool) {
	name, _ := data["identifier"].(string)
	renewal, _ := data["renewal"].(bool)
	return name, renewal
}

// writeContext returns a context for a short database call that must finish also if the
// request ends, for example the order that caused it.
func writeContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), dbWriteTimeout)
}

// dbWriteTimeout is the longest time of one short write that must finish after the request.
const dbWriteTimeout = 5 * time.Second

// trackOrder logs the start and the end of an ACME order, so that the log shows an order that
// takes minutes, and records the order that runs now for the Insights page and the Certificates
// page. The result of the order ends the record (see store.RecordACMEEvent). A failed write only
// goes to the log, so that it cannot stop an order.
func trackOrder(ctx context.Context, db *sql.DB, logger *slog.Logger, event string, data map[string]any) {
	name, renewal := orderEvent(data)
	switch event {
	case eventObtaining:
		logger.InfoContext(ctx, "started an ACME order", "dns_name", name, "renewal", renewal)
		writeCtx, cancel := writeContext(ctx)
		defer cancel()
		if err := store.StartOrder(writeCtx, db, name, renewal); err != nil {
			logger.WarnContext(ctx, "cannot record the ACME order", "dns_name", name, "error", err)
		}
	case eventObtained:
		logger.InfoContext(ctx, "the ACME order finished and the server has the certificate", "dns_name", name, "renewal", renewal)
	case eventFailed:
		err, _ := data["error"].(error)
		logger.WarnContext(ctx, "the ACME order failed", "dns_name", name, "renewal", renewal, "error", err)
	}
}

// recordCertificate adds the certificate that CertMagic saved to the certificate history. A failed
// write only goes to the log.
func recordCertificate(ctx context.Context, db *sql.DB, magic *certmagic.Config, logger *slog.Logger, data map[string]any) {
	name, renewal := orderEvent(data)
	if name == "" {
		return
	}
	ctx, cancel := writeContext(ctx)
	defer cancel()
	leaf, err := storedLeaf(ctx, magic, name)
	if err != nil {
		logger.WarnContext(ctx, "cannot read the new certificate for the history", "dns_name", name, "error", err)
		return
	}
	info := tlscheck.Info(leaf)
	if err = store.RecordCertificate(ctx, db, store.CertificateRecord{
		DNSName: name, SHA256: info.GetSha256(), Info: marshalInfo(info), Renewal: renewal,
	}); err != nil {
		logger.WarnContext(ctx, "cannot record the certificate in the history", "dns_name", name, "error", err)
	}
}

// storedLeaf returns the leaf certificate that CertMagic has in storage for dnsName. The name must
// be exact: the wildcard of a parent name does not match. If storage has no certificate, the error
// is [fs.ErrNotExist].
func storedLeaf(ctx context.Context, magic *certmagic.Config, dnsName string) (*x509.Certificate, error) {
	data, err := magic.Storage.Load(ctx, certmagic.StorageKeys.SiteCert(magic.Issuers[0].IssuerKey(), dnsName))
	if err != nil {
		return nil, fmt.Errorf("load the certificate of %s: %w", dnsName, err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("the certificate of %s is not PEM", dnsName)
	}
	return x509.ParseCertificate(block.Bytes)
}
