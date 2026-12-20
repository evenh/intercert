package config

import (
	"slices"
	"strings"
	"testing"
)

// TestNames makes sure that Names gives the names of Certificates in lowercase, sorted and once.
func TestNames(t *testing.T) {
	t.Parallel()
	c := ClientConfig{Certificates: []Certificate{
		{Name: "c.example.com"}, {Name: "B.example.com"}, {Name: "a.example.com"}, {Name: "b.example.com"},
	}}
	want := []string{"a.example.com", "b.example.com", "c.example.com"}
	if got := c.Names(); !slices.Equal(got, want) {
		t.Errorf("Names() = %v, want %v", got, want)
	}
}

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
