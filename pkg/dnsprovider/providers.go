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
	default:
		return nil, errors.New("unknown provider: " + name)
	}
}
