package server

import (
	"fmt"
	"log/slog"
	"slices"
	"strings"

	"github.com/bobesa/go-domain-util/domainutil"
)

// allowlist holds the base domains that the server can issue certificates for.
type allowlist struct {
	domains []string // lowercase base domains, for example "example.com"
	logger  *slog.Logger
}

// newAllowlist returns an allowlist for domains. An empty list allows all names.
func newAllowlist(domains []string, logger *slog.Logger) *allowlist {
	lowercased := make([]string, len(domains))
	for i, domain := range domains {
		lowercased[i] = strings.ToLower(domain)
	}

	if len(lowercased) == 0 {
		logger.Warn("the domain allowlist is empty, so the server allows all DNS names")
	} else {
		logger.Info("loaded the domain allowlist", slog.Any("domains", lowercased))
	}

	return &allowlist{domains: lowercased, logger: logger}
}

// isDNSNameAllowed returns nil when the base domain of dnsName is in the allowlist.
// An empty allowlist allows all names.
func (a *allowlist) isDNSNameAllowed(dnsName string) error {
	if len(a.domains) == 0 {
		return nil
	}

	base := domainutil.Domain(dnsName)
	if base == "" {
		return fmt.Errorf("cannot find the base domain of %q", dnsName)
	}
	if !slices.Contains(a.domains, base) {
		return fmt.Errorf("base domain %q is not in the allowlist", base)
	}
	return nil
}
