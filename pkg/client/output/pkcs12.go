package output

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"software.sslmate.com/src/go-pkcs12"
)

// pkcs12File writes the private key and the chain to a PKCS #12 file (.pfx or .p12), for IIS,
// Java and .NET.
type pkcs12File struct {
	Perms `yaml:",squash"`

	Path         string `yaml:"path"`
	PasswordFile string `yaml:"password_file"` // If empty, the password is empty.
	// Legacy selects 3DES encryption for software that cannot read AES, for example Windows
	// Server 2016 and Java 8 before update 301.
	Legacy bool `yaml:"legacy"`

	password string
}

func newPKCS12(fields map[string]any) (Output, error) {
	var o pkcs12File
	if err := decode(fields, &o); err != nil {
		return nil, err
	}
	if o.Path == "" {
		return nil, errors.New("path must be set")
	}
	if o.PasswordFile != "" {
		data, err := os.ReadFile(o.PasswordFile)
		if err != nil {
			return nil, fmt.Errorf("read the password: %w", err)
		}
		o.password = strings.TrimSpace(string(data))
	}
	return &o, o.resolve()
}

func (o *pkcs12File) Write(b Bundle) (bool, []string, error) {
	env := []string{"INTERCERT_PFX_PATH=" + o.Path}
	if data, err := os.ReadFile(o.Path); err == nil {
		if _, leaf, _, decodeErr := pkcs12.DecodeChain(data, o.password); decodeErr == nil && isLeaf(leaf, b) {
			return false, env, nil
		}
	}
	encoder := pkcs12.Modern
	if o.Legacy {
		encoder = pkcs12.LegacyDES
	}
	data, err := encoder.Encode(b.Key, b.Leaf(), b.Chain[1:], o.password)
	if err != nil {
		return false, env, fmt.Errorf("encode %s: %w", o.Path, err)
	}
	return true, env, o.write(o.Path, data)
}
