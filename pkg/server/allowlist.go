package server

import (
	"fmt"
	"log/slog"
	"slices"
	"strings"
)

// allowlist holds the domains that the server can issue certificates for.
type allowlist struct {
	domains []string // lowercase domains, for example "example.com"
	logger  *slog.Logger
}

// newAllowlist returns an allowlist for domains. An empty list allows all names.
func newAllowlist(domains []string, logger *slog.Logger) *allowlist {
	lowercased := make([]string, len(domains))
	for i, domain := range domains {
		lowercased[i] = strings.TrimSuffix(strings.ToLower(domain), ".")
	}

	if len(lowercased) == 0 {
		logger.Warn("the domain allowlist is empty, so the server allows all DNS names")
	} else {
		logger.Info("loaded the domain allowlist", slog.Any("domains", lowercased))
	}

	return &allowlist{domains: lowercased, logger: logger}
}

// isDNSNameAllowed returns nil when dnsName is a domain of the allowlist or a name under it.
// An empty allowlist allows all names.
func (a *allowlist) isDNSNameAllowed(dnsName string) error {
	if len(a.domains) == 0 {
		return nil
	}
	name := strings.TrimSuffix(strings.ToLower(dnsName), ".")
	if slices.ContainsFunc(a.domains, func(d string) bool { return name == d || strings.HasSuffix(name, "."+d) }) {
		return nil
	}
	return fmt.Errorf("%q is not in the domain allowlist", dnsName)
}
