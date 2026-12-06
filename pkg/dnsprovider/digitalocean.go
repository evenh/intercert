package dnsprovider

import (
	"errors"
	"os"

	"github.com/caddyserver/certmagic"
	"github.com/libdns/digitalocean"
)

func newDigitalOcean() (certmagic.DNSProvider, error) {
	token, found := os.LookupEnv("DO_AUTH_TOKEN")
	if !found {
		return nil, errors.New("DO_AUTH_TOKEN environment variable not found")
	}
	return &digitalocean.Provider{APIToken: token}, nil
}
