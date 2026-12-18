// Package output writes certificates in the formats that the software on a machine reads. Each
// format is one type with a name. A new format needs one file and one line in factories.
package output

import (
	"bytes"
	"crypto"
	"crypto/sha1" //nolint:gosec // Windows identifies a certificate by the SHA-1 thumbprint.
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/go-viper/mapstructure/v2"
)

// Bundle is the certificate that each output gets.
type Bundle struct {
	Name  string              // The DNS name.
	Chain []*x509.Certificate // The leaf certificate first.
	Key   crypto.Signer
}

// Leaf returns the leaf certificate.
func (b Bundle) Leaf() *x509.Certificate {
	return b.Chain[0]
}

// Thumbprint returns the SHA-1 hash of the leaf certificate in uppercase hex, as Windows shows it.
func (b Bundle) Thumbprint() string {
	sum := sha1.Sum(b.Leaf().Raw) //nolint:gosec // The thumbprint is an identifier, not a signature.
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

// certPEM returns the chain as PEM.
func (b Bundle) certPEM() []byte {
	var out bytes.Buffer
	for _, c := range b.Chain {
		_ = pem.Encode(&out, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	}
	return out.Bytes()
}

// keyPEM returns the private key as PKCS #8 PEM.
func (b Bundle) keyPEM() ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(b.Key)
	if err != nil {
		return nil, fmt.Errorf("encode the private key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// Output writes a certificate to one target.
type Output interface {
	// Write makes the target match b. If the target has the certificate already, Write changes
	// nothing and returns changed=false. env holds the variables for the hooks, for example
	// INTERCERT_PFX_PATH. Write returns env also if nothing changed.
	Write(b Bundle) (changed bool, env []string, err error)
}

// Factory makes an output from the fields of its configuration.
type Factory func(fields map[string]any) (Output, error)

// factories returns the output types. To add a type, add a file with its Factory and a line here.
func factories() map[string]Factory {
	f := map[string]Factory{
		"pem":        newPEM,
		"pem-bundle": newPEMBundle,
		"pkcs12":     newPKCS12,
	}
	maps.Copy(f, platformFactories())
	return f
}

// Types returns the sorted names of the output types on this operating system.
func Types() []string {
	return slices.Sorted(maps.Keys(factories()))
}

// New makes an output of type typ. fields are the other configuration fields of the output. An
// unknown type or an unknown field is an error, so a mistake stops the client at the start.
func New(typ string, fields map[string]any) (Output, error) {
	f, ok := factories()[typ]
	if !ok {
		return nil, fmt.Errorf("unknown output type %q, the types are %s", typ, strings.Join(Types(), ", "))
	}
	o, err := f(fields)
	if err != nil {
		return nil, fmt.Errorf("output %s: %w", typ, err)
	}
	return o, nil
}

// decode puts fields into the struct that target points to. Unknown fields are an error.
func decode(fields map[string]any, target any) error {
	d, err := mapstructure.NewDecoder(&mapstructure.DecoderConfig{
		ErrorUnused: true,
		TagName:     "yaml",
		Result:      target,
	})
	if err != nil {
		return err
	}
	return d.Decode(fields)
}

// Perms is the access configuration of an output that writes files. It is exported only so that
// the decoder can fill the fields of the outputs that embed it.
type Perms struct {
	Mode  string `yaml:"mode"`  // Octal, for example "0640". The default is "0600".
	Group string `yaml:"group"` // The group of the files. Not used on Windows.

	mode os.FileMode
	gid  int // -1 if no group.
}

// resolve makes sure that the mode and the group are valid. A mode that gives access to other
// users is not valid.
func (f *Perms) resolve() error {
	f.mode, f.gid = 0o600, -1
	if f.Mode != "" {
		m, err := strconv.ParseUint(f.Mode, 8, 32)
		if err != nil || m > 0o777 {
			return fmt.Errorf("mode %q is not an octal file mode", f.Mode)
		}
		// Each output has the private key, so other users must not read it.
		if m&0o007 != 0 {
			return fmt.Errorf("mode %q gives access to other users, and the file has the private key", f.Mode)
		}
		f.mode = os.FileMode(m)
	}
	if f.Group != "" && runtime.GOOS != "windows" {
		g, err := user.LookupGroup(f.Group)
		if err != nil {
			return fmt.Errorf("find group %s: %w", f.Group, err)
		}
		if f.gid, err = strconv.Atoi(g.Gid); err != nil {
			return fmt.Errorf("group %s has no numeric ID: %w", f.Group, err)
		}
		if !memberOf(f.gid) {
			// Without this check, the first write fails with "operation not permitted".
			return fmt.Errorf("the user of the client is not a member of group %s, so the client cannot set it on the files", f.Group)
		}
	}
	return nil
}

// memberOf reports whether the process can set the group gid on a file that it owns. Root can set
// each group. Another user can set only the groups that it is a member of.
func memberOf(gid int) bool {
	if os.Geteuid() == 0 || gid == os.Getegid() {
		return true
	}
	groups, err := os.Getgroups()
	return err != nil || slices.Contains(groups, gid) // If the groups are not known, the write tells.
}

// write replaces path with data. It writes a temporary file in the same directory, sets the mode
// and the group, and renames it. Thus a reader never sees a partial file.
func (f *Perms) write(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".intercert-*")
	if err != nil {
		return fmt.Errorf("create a temporary file in %s: %w", dir, err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Chmod(f.mode)
	}
	if err == nil && f.gid >= 0 {
		err = tmp.Chown(-1, f.gid)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if err = errors.Join(err, tmp.Close()); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err = os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("replace %s: %w", path, err)
	}
	return nil
}

// isLeaf reports whether c is the leaf certificate of b.
func isLeaf(c *x509.Certificate, b Bundle) bool {
	return c != nil && bytes.Equal(c.Raw, b.Leaf().Raw)
}
