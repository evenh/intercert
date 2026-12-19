package dnsprovider

import (
	"cmp"
	"os"

	"github.com/caddyserver/certmagic"
	"github.com/libdns/route53"
)

// newRoute53 returns the provider for Amazon Route 53. The AWS SDK finds the credentials in the
// usual order: the environment (AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY), the shared
// configuration (AWS_PROFILE), and the role of the platform (IRSA, ECS, EC2).
func newRoute53() (certmagic.DNSProvider, error) {
	// Route 53 has one global endpoint that signs requests for us-east-1. The SDK fails without a
	// region.
	region := cmp.Or(os.Getenv("AWS_REGION"), "us-east-1")
	return &route53.Provider{Region: region, HostedZoneID: os.Getenv("AWS_HOSTED_ZONE_ID")}, nil
}
