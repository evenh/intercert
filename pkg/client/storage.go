package client

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
)

// CertStorage keeps certificates and their private keys in the certificate directory of the client.
type CertStorage struct {
	storageDirectory string
	log              *slog.Logger
	mu               sync.RWMutex
}

// NewCertStorage opens the certificate directory. It creates the directory when it does not exist.
func NewCertStorage(storageDirectory string, logger *slog.Logger) (*CertStorage, error) {
	if err := os.MkdirAll(storageDirectory, 0o750); err != nil {
		return nil, fmt.Errorf("create certificate directory: %w", err)
	}
	return &CertStorage{storageDirectory: storageDirectory, log: logger}, nil
}

// LocallyStoredDomains returns the sorted DNS names that have a readable certificate and a matching key.
func (c *CertStorage) LocallyStoredDomains() ([]string, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	files, err := os.ReadDir(c.storageDirectory)
	if err != nil {
		return nil, err
	}
	var domains []string
	for _, file := range files {
		if name, ok := strings.CutSuffix(file.Name(), ".cer"); ok && !file.IsDir() {
			if rest, wildcard := strings.CutPrefix(name, wildcardFilePrefix); wildcard {
				name = "*." + rest
			}
			if _, loadErr := c.loadCertificate(name); loadErr == nil {
				domains = append(domains, name)
			}
		}
	}
	slices.Sort(domains)
	return domains, nil
}

func (c *CertStorage) certificateNeedsRefresh(domain string, now time.Time) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	leaf, err := c.loadCertificate(domain)
	return err != nil || now.Before(leaf.NotBefore) || !leaf.NotAfter.After(now.Add(refreshBefore))
}

func (c *CertStorage) loadCertificate(domain string) (*x509.Certificate, error) {
	certFile, keyFile, err := c.paths(domain)
	if err != nil {
		return nil, err
	}
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	if err = pair.Leaf.VerifyHostname(domain); err != nil {
		return nil, err
	}
	return pair.Leaf, nil
}

// Store makes sure that the certificate pair is valid. Then it writes both files to temporary
// files and replaces the installed pair.
func (c *CertStorage) Store(domain string, response *api.IssueCertResponse) error {
	certFile, keyFile, err := c.paths(domain)
	if err != nil {
		return err
	}
	pair, err := tls.X509KeyPair([]byte(response.GetCertificate()), []byte(response.GetPrivateKey()))
	if err != nil {
		return fmt.Errorf("invalid certificate pair for %q: %w", domain, err)
	}
	if err = pair.Leaf.VerifyHostname(domain); err != nil {
		return fmt.Errorf("certificate does not match %q: %w", domain, err)
	}
	if now := time.Now(); now.Before(pair.Leaf.NotBefore) || !now.Before(pair.Leaf.NotAfter) {
		return fmt.Errorf("certificate for %q is outside its validity period", domain)
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	stagedCert, err := c.stageFile(response.GetCertificate())
	if err != nil {
		return fmt.Errorf("stage certificate: %w", err)
	}
	defer os.Remove(stagedCert)
	stagedKey, err := c.stageFile(response.GetPrivateKey())
	if err != nil {
		return fmt.Errorf("stage private key: %w", err)
	}
	defer os.Remove(stagedKey)

	// If the key file cannot be replaced, the backup puts the previous certificate back.
	var backup string
	oldCert, err := os.ReadFile(certFile)
	if err == nil {
		backup, err = c.stageFile(string(oldCert))
		if err != nil {
			return fmt.Errorf("back up installed certificate: %w", err)
		}
		defer func() {
			if backup != "" {
				_ = os.Remove(backup)
			}
		}()
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read installed certificate: %w", err)
	}
	if err = os.Rename(stagedCert, certFile); err != nil {
		return fmt.Errorf("publish certificate: %w", err)
	}
	if err = os.Rename(stagedKey, keyFile); err != nil {
		publishErr := fmt.Errorf("publish private key: %w", err)
		if backup == "" {
			return errors.Join(publishErr, os.Remove(certFile))
		}
		if restoreErr := os.Rename(backup, certFile); restoreErr != nil {
			rollbackErr := fmt.Errorf("restore certificate from %q: %w", backup, restoreErr)
			backup = ""
			return errors.Join(publishErr, rollbackErr)
		}
		return publishErr
	}
	c.log.Info("wrote the certificate files", "dns_name", domain, "location", certFile)
	return nil
}

func (c *CertStorage) stageFile(contents string) (string, error) {
	file, err := os.CreateTemp(c.storageDirectory, ".intercert-*")
	if err != nil {
		return "", err
	}
	_, writeErr := file.WriteString(contents)
	if writeErr == nil {
		writeErr = file.Sync()
	}
	if err = errors.Join(writeErr, file.Close()); err != nil {
		_ = os.Remove(file.Name())
		return "", err
	}
	return file.Name(), nil
}

// wildcardFilePrefix replaces "*." in the file name of a wildcard certificate, because Windows
// does not allow "*" in file names. The prefix is the same as in CertMagic.
const wildcardFilePrefix = "wildcard_."

func (c *CertStorage) paths(domain string) (string, string, error) {
	name := strings.ToLower(domain)
	if rest, wildcard := strings.CutPrefix(name, "*."); wildcard {
		name = wildcardFilePrefix + rest
	}
	if name == "" || strings.ContainsAny(name, "*/\\:\x00") || !filepath.IsLocal(name+".cer") {
		return "", "", fmt.Errorf("invalid certificate file name %q", domain)
	}
	return filepath.Join(c.storageDirectory, name+".cer"), filepath.Join(c.storageDirectory, name+".key"), nil
}
