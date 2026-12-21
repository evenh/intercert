package config

import "strings"

const (
	// MaxNames is the largest number of DNS names in one enrollment or one renewal stream.
	MaxNames = 100
	// MaxHostnameLength is the longest DNS name.
	MaxHostnameLength = 253
	// maxLabelLength is the longest label of a DNS name.
	maxLabelLength = 63
)

// NormalizeName returns name in lowercase and without a final dot. The server and the client
// use this form for each DNS name.
func NormalizeName(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}

// ValidDNSName reports whether name is a DNS name that the server can get a certificate for: at
// least two labels of 1 to 63 letters, digits, hyphens or underscores. Only the first label of
// a wildcard name is "*", as ACME requires. A wildcard covers one label only.
func ValidDNSName(name string) bool {
	labels := strings.Split(name, ".")
	if len(name) > MaxHostnameLength || len(labels) < 2 {
		return false
	}
	for i, label := range labels {
		if label == "*" && i == 0 {
			continue
		}
		if label == "" || len(label) > maxLabelLength || strings.ContainsFunc(label, NotLabelRune) {
			return false
		}
	}
	return true
}

// NotLabelRune reports whether r cannot be in a DNS label.
func NotLabelRune(r rune) bool {
	return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' && r != '_'
}
