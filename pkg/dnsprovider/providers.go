package dnsprovider

import (
	"errors"

	"github.com/libdns/libdns"
)

// DNSProvider is the set of libdns operations CertMagic needs to solve DNS-01 challenges.
type DNSProvider interface {
	libdns.RecordGetter
	libdns.RecordAppender
	libdns.RecordSetter
	libdns.RecordDeleter
}

// GetProvider returns the configured DNS provider with the given name.
func GetProvider(name string) (DNSProvider, error) {
	switch name {
	case "digitalocean":
		return newDigitalOcean()
	default:
		return nil, errors.New("unknown provider: " + name)
	}
}
