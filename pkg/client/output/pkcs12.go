package output

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"software.sslmate.com/src/go-pkcs12"
)

// pkcs12File writes the private key and the chain to a PKCS #12 file (.pfx or .p12), for IIS,
// Java and .NET. The file has one key entry with the leaf certificate and the chain.
//
// ponytail: go-pkcs12 cannot set a friendlyName on the key, so Java gives the entry the alias "1".
// If go-pkcs12 can set a friendlyName, add an alias field.
type pkcs12File struct {
	Perms `yaml:",squash"`

	Path         string `yaml:"path"`
	PasswordFile string `yaml:"password_file"` // Required. Java needs a password for a key entry.
	// Legacy selects 3DES encryption for software that cannot read AES, for example Windows
	// Server 2016.
	Legacy bool `yaml:"legacy"`

	password string
}

func newPKCS12(fields map[string]any) (Output, error) {
	var o pkcs12File
	if err := decode(fields, &o); err != nil {
		return nil, err
	}
	if o.Path == "" || o.PasswordFile == "" {
		return nil, errors.New("path and password_file must be set")
	}
	data, err := os.ReadFile(o.PasswordFile)
	if err != nil {
		return nil, fmt.Errorf("read the password: %w", err)
	}
	if o.password = strings.TrimSpace(string(data)); o.password == "" {
		return nil, fmt.Errorf("password file %s is empty", o.PasswordFile)
	}
	return &o, nil
}

func (o *pkcs12File) Write(b Bundle) (bool, []string, error) {
	env := []string{"INTERCERT_PFX_PATH=" + o.Path}
	if data, err := os.ReadFile(o.Path); err == nil {
		if _, leaf, _, decodeErr := pkcs12.DecodeChain(data, o.password); decodeErr == nil && isLeaf(leaf, b) {
			return false, env, nil
		}
	}
	// Modern2023 is PBES2 with AES-256-CBC and an HMAC-SHA-256 MAC. Java 11.0.12 and later reads
	// it. Do not use pkcs12.Modern, because a later version can select an encoder that Java 11
	// cannot read.
	encoder := pkcs12.Modern2023
	if o.Legacy {
		encoder = pkcs12.LegacyDES
	}
	data, err := encoder.Encode(b.Key, b.Leaf(), b.Chain[1:], o.password)
	if err != nil {
		return false, env, fmt.Errorf("encode %s: %w", o.Path, err)
	}
	return true, env, o.write(o.Path, data)
}
