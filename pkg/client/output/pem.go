package output

import (
	"crypto/tls"
	"errors"
)

// pemFiles writes the chain and the private key to two PEM files.
type pemFiles struct {
	Perms `yaml:",squash"`

	Cert string `yaml:"cert"`
	Key  string `yaml:"key"`
}

func newPEM(fields map[string]any) (Output, error) {
	var o pemFiles
	if err := decode(fields, &o); err != nil {
		return nil, err
	}
	if o.Cert == "" || o.Key == "" {
		return nil, errors.New("cert and key must be set")
	}
	return &o, o.resolve()
}

// NewPEM returns a pem output with mode 0600. The client uses it if a certificate has no outputs.
func NewPEM(cert, key string) Output {
	o := &pemFiles{Cert: cert, Key: key}
	_ = o.resolve() // No mode and no group: resolve sets the defaults.
	return o
}

func (o *pemFiles) Write(b Bundle) (bool, []string, error) {
	env := []string{"INTERCERT_CERT_PATH=" + o.Cert, "INTERCERT_KEY_PATH=" + o.Key}
	if pair, err := tls.LoadX509KeyPair(o.Cert, o.Key); err == nil && isLeaf(pair.Leaf, b) {
		return false, env, nil
	}
	key, err := b.keyPEM()
	if err != nil {
		return false, env, err
	}
	// ponytail: the key comes first, and the files do not change together. If the second write
	// fails, the pair does not match, and the next reconcile writes both again.
	if err = o.write(o.Key, key); err != nil {
		return false, env, err
	}
	return true, env, o.write(o.Cert, b.certPEM())
}
