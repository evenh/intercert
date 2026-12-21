package output

import (
	"crypto/tls"
	"errors"
	"os"
	"path/filepath"
)

var errSamePEMPath = errors.New("cert and key are the same file, use the type pem-bundle for one file")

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
		return nil, errSamePEMPath
	}
	return &o, nil
}

func (o *pemFiles) Write(b Bundle) (bool, []string, error) {
	env := []string{"INTERCERT_CERT_PATH=" + o.Cert, "INTERCERT_KEY_PATH=" + o.Key}
	if samePath(o.Cert, o.Key) || sameEntry(o.Cert, o.Key) {
		return false, env, errSamePEMPath
	}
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
	// The file names can resolve to the same entry once the key exists.
	if sameEntry(o.Cert, o.Key) {
		return true, env, errSamePEMPath
	}
	return true, env, o.write(o.Cert, b.certPEM())
}

// samePath compares the targets of two renames. A rename replaces a symlink at the file name.
func samePath(a, b string) bool {
	abs := func(p string) string {
		if full, err := filepath.Abs(p); err == nil {
			return full
		}
		return filepath.Clean(p)
	}
	a, b = abs(a), abs(b)
	return filepath.Base(a) == filepath.Base(b) &&
		resolveDirectory(filepath.Dir(a)) == resolveDirectory(filepath.Dir(b))
}

// resolveDirectory resolves symlinks in the existing part of dir.
func resolveDirectory(dir string) string {
	resolved, err := filepath.EvalSymlinks(dir)
	if err == nil {
		return resolved
	}
	parent := filepath.Dir(dir)
	if errors.Is(err, os.ErrNotExist) && parent != dir {
		return filepath.Join(resolveDirectory(parent), filepath.Base(dir))
	}
	return dir
}

// sameEntry reports whether a and b refer to the same existing file entry.
func sameEntry(a, b string) bool {
	first, err := os.Lstat(a)
	if err != nil {
		return false
	}
	second, err := os.Lstat(b)
	return err == nil && os.SameFile(first, second)
}
