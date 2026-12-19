package dnsprovider

import (
	"errors"
	"os"

	"github.com/caddyserver/certmagic"
	"github.com/libdns/digitalocean"
)

func newDigitalOcean() (certmagic.DNSProvider, error) {
	token := os.Getenv("DO_AUTH_TOKEN")
	if token == "" {
		return nil, errors.New("DO_AUTH_TOKEN environment variable not found")
	}
	return &digitalocean.Provider{APIToken: token}, nil
}
