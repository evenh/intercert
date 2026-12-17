package dnsprovider

import (
	"errors"
	"os"

	"github.com/caddyserver/certmagic"
	"github.com/libdns/googleclouddns"
)

// newCloudDNS returns the provider for Google Cloud DNS. The project comes from
// GCP_PROJECT or GOOGLE_CLOUD_PROJECT. Google finds the credentials with Application Default
// Credentials: GOOGLE_APPLICATION_CREDENTIALS, or the service account of the platform
// (Workload Identity).
func newCloudDNS() (certmagic.DNSProvider, error) {
	project := os.Getenv("GCP_PROJECT")
	if project == "" {
		project = os.Getenv("GOOGLE_CLOUD_PROJECT")
	}
	if project == "" {
		return nil, errors.New("GCP_PROJECT environment variable not found")
	}
	return &googleclouddns.Provider{Project: project}, nil
}
