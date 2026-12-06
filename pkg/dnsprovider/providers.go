package dnsprovider

import (
	"errors"

	"github.com/libdns/libdns"
)

// DNSProvider is the set of libdns operations that CertMagic needs for DNS-01 challenges.
type DNSProvider interface {
	libdns.RecordGetter
	libdns.RecordAppender
	libdns.RecordSetter
	libdns.RecordDeleter
}

// New returns the DNS provider called name. It reads the credentials from the environment.
func New(name string) (DNSProvider, error) {
	switch name {
	case "digitalocean":
		return newDigitalOcean()
	default:
		return nil, errors.New("unknown provider: " + name)
	}
}
