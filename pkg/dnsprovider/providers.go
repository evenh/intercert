package dnsprovider

import (
	"errors"

	"github.com/caddyserver/certmagic"
)

// New returns the DNS provider called name. It reads the credentials from the environment.
func New(name string) (certmagic.DNSProvider, error) {
	switch name {
	case "digitalocean":
		return newDigitalOcean()
	case "route53":
		return newRoute53()
	case "clouddns":
		return newCloudDNS()
	default:
		return nil, errors.New("unknown provider: " + name + ". Use digitalocean, route53 or clouddns")
	}
}
