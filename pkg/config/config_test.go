package config

import (
	"slices"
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
	c := ClientConfig{Hostname: "intercert.example.com", Port: 443}
	if got, want := c.DialTarget(), "passthrough:///intercert.example.com:443"; got != want {
		t.Errorf("DialTarget() = %q, want %q", got, want)
	}
}
