package config

import (
	"strings"
	"testing"
)

// TestDialTarget makes sure that the target has the passthrough scheme and the address.
func TestDialTarget(t *testing.T) {
	t.Parallel()
	c := ClientConfig{Server: "intercert.example.com:443"}
	if got, want := c.DialTarget(), "passthrough:///intercert.example.com:443"; got != want {
		t.Errorf("DialTarget() = %q, want %q", got, want)
	}
}

// TestValidateServer makes sure that the server address has a host and a good port.
func TestValidateServer(t *testing.T) {
	t.Parallel()
	for server, ok := range map[string]bool{
		"intercert.example.com:6300": true, "[::1]:6300": true, "": false, "intercert.example.com": false,
		":6300": false, "intercert.example.com:": false, "intercert.example.com:http": false,
		"intercert.example.com:0": false, "intercert.example.com:70000": false,
	} {
		err := (&ClientConfig{Server: server}).ValidateServer()
		if (err == nil) != ok {
			t.Errorf("ValidateServer(%q) = %v, want ok=%t", server, err, ok)
		}
		want := "must have the form host:port, for example intercert.example.com:6300"
		if server == "" {
			want = "client.server is empty: set it to host:port, for example intercert.example.com:6300"
		}
		if err != nil && !strings.Contains(err.Error(), want) {
			t.Errorf("ValidateServer(%q) = %q, want text %q", server, err, want)
		}
	}
}

// TestValidDNSName makes sure that the rule accepts a wildcard in the first label only, and
// rejects one label, empty labels, bad characters and long names.
func TestValidDNSName(t *testing.T) {
	t.Parallel()
	tests := map[string]bool{
		"example.com": true, "*.example.com": true, "a_b-c.example.com": true,
		"example": false, "a.*.com": false, "*": false, "a..com": false, "example.com.": false,
		"a b.example.com": false, "ä.example.com": false,
		strings.Repeat("a", 63) + ".com": true, strings.Repeat("a", 64) + ".com": false,
		strings.Repeat("a.", 126) + "ab": false,
	}
	for name, want := range tests {
		if got := ValidDNSName(name); got != want {
			t.Errorf("ValidDNSName(%q) = %v, want %v", name, got, want)
		}
	}
	if got := NormalizeName("Web.Example.COM."); got != "web.example.com" {
		t.Errorf("NormalizeName = %q", got)
	}
}
