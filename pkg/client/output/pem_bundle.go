package output

import (
	"crypto/tls"
	"errors"
	"os"
)

// pemBundle writes the private key and the chain to one PEM file, for example for HAProxy.
type pemBundle struct {
	Perms `yaml:",squash"`

	Path string `yaml:"path"`
}

func newPEMBundle(fields map[string]any) (Output, error) {
	var o pemBundle
	if err := decode(fields, &o); err != nil {
		return nil, err
	}
	if o.Path == "" {
		return nil, errors.New("path must be set")
	}
	return &o, nil
}

func (o *pemBundle) Write(b Bundle) (bool, []string, error) {
	env := []string{"INTERCERT_BUNDLE_PATH=" + o.Path}
	if data, err := os.ReadFile(o.Path); err == nil {
		if pair, pairErr := tls.X509KeyPair(data, data); pairErr == nil && sameChain(b, pair.Certificate) {
			return false, env, o.fix(o.Path)
		}
	}
	key, err := b.keyPEM()
	if err != nil {
		return false, env, err
	}
	return true, env, o.write(o.Path, append(key, b.certPEM()...))
}
