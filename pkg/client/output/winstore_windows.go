//go:build windows

package output

import (
	"crypto/sha1" //nolint:gosec // Windows finds a certificate by the SHA-1 thumbprint.
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
	"software.sslmate.com/src/go-pkcs12"
)

// platformFactories returns the output types that only Windows has.
func platformFactories() map[string]Factory {
	return map[string]Factory{"windows-store": newWinStore}
}

// winStore imports the certificate and the private key into a store of the local machine, for
// example LocalMachine\My for IIS. The private key cannot be exported.
// ponytail: only the leaf goes into the store. Windows gets the intermediates from AIA.
type winStore struct {
	Store string `yaml:"store"` // The default is "My".
}

func newWinStore(fields map[string]any) (Output, error) {
	o := winStore{Store: "My"}
	if err := decode(fields, &o); err != nil {
		return nil, err
	}
	return &o, nil
}

const encoding = windows.X509_ASN_ENCODING | windows.PKCS_7_ASN_ENCODING

func (o *winStore) Write(b Bundle) (bool, []string, error) {
	env := []string{`INTERCERT_STORE=LocalMachine\` + o.Store}
	name, err := windows.UTF16PtrFromString(o.Store)
	if err != nil {
		return false, env, err
	}
	store, err := windows.CertOpenStore(windows.CERT_STORE_PROV_SYSTEM, 0, 0, windows.CERT_SYSTEM_STORE_LOCAL_MACHINE, uintptr(unsafe.Pointer(name)))
	if err != nil {
		return false, env, fmt.Errorf(`open the store LocalMachine\%s: %w`, o.Store, err)
	}
	defer func() { _ = windows.CertCloseStore(store, 0) }()
	if c := findLeaf(store, b); c != nil {
		_ = windows.CertFreeCertificateContext(c)
		return false, env, nil
	}

	// PFXImportCertStore is the only API that imports a private key with its certificate. 3DES
	// works on all supported versions of Windows. The PFX stays in memory.
	pfx, err := pkcs12.LegacyDES.Encode(b.Key, b.Leaf(), b.Chain[1:], "")
	if err != nil {
		return false, env, fmt.Errorf("encode the PFX: %w", err)
	}
	password, _ := windows.UTF16PtrFromString("")
	imported, err := windows.PFXImportCertStore(
		&windows.CryptDataBlob{Size: uint32(len(pfx)), Data: &pfx[0]}, //nolint:gosec // A PFX is a few KB.
		password, windows.CRYPT_MACHINE_KEYSET)
	if err != nil {
		return false, env, fmt.Errorf("import the PFX: %w", err)
	}
	defer func() { _ = windows.CertCloseStore(imported, 0) }()
	leaf := findLeaf(imported, b)
	if leaf == nil {
		return false, env, fmt.Errorf("the imported PFX has no certificate for %s", b.Name)
	}
	defer func() { _ = windows.CertFreeCertificateContext(leaf) }()
	err = windows.CertAddCertificateContextToStore(store, leaf, windows.CERT_STORE_ADD_REPLACE_EXISTING, nil)
	if err != nil {
		// The import kept the private key in MachineKeys. Nothing uses it, and each retry would
		// add one more.
		deleteKey(leaf)
		return false, env, fmt.Errorf(`add the certificate to LocalMachine\%s: %w`, o.Store, err)
	}
	return true, env, nil
}

// deleteKey deletes the persisted CNG private key of c. An ECDSA key is always a CNG key.
func deleteKey(c *windows.CertContext) {
	var key windows.Handle
	var spec uint32
	var callerFrees bool
	err := windows.CryptAcquireCertificatePrivateKey(c,
		windows.CRYPT_ACQUIRE_ONLY_NCRYPT_KEY_FLAG|windows.CRYPT_ACQUIRE_SILENT_FLAG, nil, &key, &spec, &callerFrees)
	if err != nil {
		return
	}
	// NCryptDeleteKey also frees the handle.
	_, _, _ = windows.NewLazySystemDLL("ncrypt.dll").NewProc("NCryptDeleteKey").Call(uintptr(key), 0)
}

// findLeaf returns the leaf certificate of b in store, or nil.
func findLeaf(store windows.Handle, b Bundle) *windows.CertContext {
	hash := sha1.Sum(b.Leaf().Raw) //nolint:gosec // The thumbprint is an identifier.
	blob := windows.CryptHashBlob{Size: uint32(len(hash)), Data: &hash[0]}
	c, err := windows.CertFindCertificateInStore(store, encoding, 0, windows.CERT_FIND_HASH, unsafe.Pointer(&blob), nil)
	if err != nil {
		return nil
	}
	return c
}
