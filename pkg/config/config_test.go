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
