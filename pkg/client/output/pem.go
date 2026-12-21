package output

import (
	"crypto/tls"
	"errors"
	"path/filepath"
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
	if samePath(o.Cert, o.Key) {
		return nil, errors.New("cert and key are the same file, use the type pem-bundle for one file")
	}
	return &o, nil
}

func (o *pemFiles) Write(b Bundle) (bool, []string, error) {
	env := []string{"INTERCERT_CERT_PATH=" + o.Cert, "INTERCERT_KEY_PATH=" + o.Key}
	if pair, err := tls.LoadX509KeyPair(o.Cert, o.Key); err == nil && sameChain(b, pair.Certificate) {
		return false, env, errors.Join(o.fix(o.Cert), o.fix(o.Key))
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

// samePath reports whether a and b name the same path. If a path has no absolute form, it uses
// the cleaned path.
func samePath(a, b string) bool {
	abs := func(p string) string {
		if full, err := filepath.Abs(p); err == nil {
			return full
		}
		return filepath.Clean(p)
	}
	return abs(a) == abs(b)
}
