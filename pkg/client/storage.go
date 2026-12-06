package client

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"log/slog"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
)

const (
	certificate = iota
	privateKey
)

// CertStorage represents where the certificates is stored at the client side
type CertStorage struct {
	storageDirectory string
	log              *slog.Logger
}

// NewCertStorage constructs an instance of the CertStorage struct, with validation
func NewCertStorage(storageDirectory string, logger *slog.Logger) *CertStorage {
	if _, err := os.Stat(storageDirectory); os.IsNotExist(err) {
		err = os.MkdirAll(storageDirectory, 0777)

		if err != nil {
			logger.Error("could not create directory for certs", slog.Any("error", err))
			os.Exit(1)
		}
	}

	return &CertStorage{
		storageDirectory: storageDirectory,
		log:              logger,
	}
}

// LocallyStoredDomains lists all domain names that has TLS certificates stored
func (c *CertStorage) LocallyStoredDomains() ([]string, error) {
	existingCerts, err := c.readCerts()

	if err != nil {
		return nil, err
	}

	sort.Strings(existingCerts)

	return existingCerts, nil
}

func (c *CertStorage) certificateNeedsRefresh(domain string, now time.Time) bool {
	certFile, _ := c.absoluteFileName(domain, certificate)
	contents, err := os.ReadFile(certFile)
	if err != nil {
		return true
	}
	block, _ := pem.Decode(contents)
	if block == nil || block.Type != "CERTIFICATE" {
		return true
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	return err != nil || !leaf.NotAfter.After(now.Add(refreshBefore))
}

// Store certificates for a given API response and domain
func (c *CertStorage) Store(domain string, response *api.IssueCertResponse) error {
	// Find disk locations
	certFile, _ := c.absoluteFileName(domain, certificate)
	keyFile, _ := c.absoluteFileName(domain, privateKey)

	locationContent := map[string]string{
		certFile: response.Certificate,
		keyFile:  response.PrivateKey,
	}

	clog := c.log.With(slog.String("dns_name", domain), slog.String("location", certFile), slog.String("key", keyFile))

	clog.Info("attempting to write cert data")

	for location, content := range locationContent {
		fh, err := os.OpenFile(location, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)

		if err != nil {
			return err
		}

		_, err = fh.WriteString(content)

		if err != nil {
			return err
		}

		err = fh.Sync()

		if err != nil {
			return err
		}

		err = fh.Close()

		if err != nil {
			return err
		}
	}

	clog.Info("successfully wrote cert data")
	return nil
}

func (c *CertStorage) absoluteFileName(domain string, keyType int) (string, error) {
	base := c.storageDirectory + "/" + strings.ToLower(domain)

	switch keyType {
	case privateKey:
		return base + ".key", nil
	case certificate:
		return base + ".cer", nil
	default:
		return "", errors.New("Unknown key type: " + strconv.Itoa(keyType))
	}
}

func (c *CertStorage) readCerts() ([]string, error) {
	var files []string
	f, err := os.Open(c.storageDirectory)

	if err != nil {
		return files, err
	}

	fileInfo, err := f.Readdir(-1)
	_ = f.Close()

	if err != nil {
		return files, err
	}

	for _, file := range fileInfo {
		trimmed := strings.TrimSuffix(file.Name(), path.Ext(file.Name()))
		files = append(files, trimmed)
	}

	return unique(files), nil
}

func unique(input []string) []string {
	u := make([]string, 0, len(input))
	m := make(map[string]bool)

	for _, val := range input {
		if _, ok := m[val]; !ok {
			m[val] = true
			u = append(u, val)
		}
	}

	return u
}
