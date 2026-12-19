package server

import (
	"cmp"
	"context"
	"database/sql"
	"fmt"
	"net/netip"
	"path"
	"slices"
	"strings"

	"github.com/evenh/intercert/pkg/config"
	"github.com/evenh/intercert/pkg/store"
)

// policy decides which machines and DNS names the server approves. The domain allowlist
// applies first. Then the rules apply in order, and the first rule that matches decides. If no
// rule matches, the default for calls with or without an enrollment key decides.
type policy struct {
	// Policy is the keys, rules and defaults that decide. If load is not nil, current gets a
	// new copy from it for each decision, so a change of an administrator applies at once.
	config.Policy

	load func(ctx context.Context) (config.Policy, error)

	allowlist *allowlist
	db        *sql.DB
	// serverName is the name of the certificate that the server gets for itself. No machine can
	// get it, because the machine would get the private key of the server. Empty if the server
	// certificate comes from a file.
	serverName string
}

// current returns the policy with the keys, rules and defaults of now. Without load, it returns
// p. The result does not load again, so a caller with many decisions can read the policy once.
// ponytail: a decision reads three small tables. Add a cache with a short time if the load
// matters.
func (p *policy) current(ctx context.Context) (*policy, error) {
	if p.load == nil {
		return p, nil
	}
	loaded, err := p.load(ctx)
	if err != nil {
		return nil, fmt.Errorf("load the policy: %w", err)
	}
	c := *p
	c.Policy = loaded
	c.load = nil
	return &c, nil
}

// maxPendingNames is the largest number of DNS names of one machine that wait for an
// administrator. It is the same as the largest number of names in one enrollment.
const maxPendingNames = maxEnrollNames

// subject is what the policy decides on. dnsName is empty for the enrollment of a machine.
type subject struct {
	dnsName  string
	hostname string
	ip       netip.Addr // The zero value if not known.
	key      string     // The name of the enrollment key. Empty if none.
}

// decide returns the action for s.
//
// A wildcard name such as "*.example.com" gets a certificate for each name one label below
// example.com. Thus a rule that matches only some of these names also applies to the wildcard.
// The strictest action wins: deny, then manual, then allow. A rule that matches the wildcard
// itself matches all of these names, so the rules after it do not apply.
// ponytail: the default also applies to a wildcard if no rule matches the wildcard itself, even
// if the earlier rules together match all its names.
func (p *policy) decide(s subject) config.Action {
	s.dnsName, s.hostname = strings.ToLower(s.dnsName), strings.ToLower(s.hostname)
	if s.dnsName != "" && p.allowlist.isDNSNameAllowed(s.dnsName) != nil {
		return config.ActionDeny
	}
	// The DNS name is the pattern: a wildcard name also covers the name of the server.
	if p.serverName != "" && matchName(s.dnsName, p.serverName, false) {
		return config.ActionDeny
	}
	if s.key != "" && !slices.ContainsFunc(p.Keys, func(k config.EnrollmentKey) bool { return k.Name == s.key }) {
		s.key = "" // The key is not in the configuration anymore.
	}
	wildcard := strings.HasPrefix(s.dnsName, "*.")
	var action config.Action // The strictest action of the rules that match some covered names.
	for _, r := range p.Rules {
		if !matchesCaller(r, s) {
			continue
		}
		if matchAny(r.Names, func(g string) bool { return matchName(g, s.dnsName, false) }) {
			return stricter(action, r.Action)
		}
		if wildcard && slices.ContainsFunc(r.Names, func(g string) bool { return matchName(g, s.dnsName, true) }) {
			action = stricter(action, r.Action)
		}
	}
	return stricter(action, p.defaultAction(s))
}

func (p *policy) defaultAction(s subject) config.Action {
	a := p.DefaultWithoutKey
	if s.key != "" {
		a = p.DefaultWithKey
	}
	return cmp.Or(a, config.ActionManual)
}

// stricter returns the stricter action of a and b. An empty a gives b.
func stricter(a, b config.Action) config.Action {
	order := []config.Action{config.ActionAllow, config.ActionManual, config.ActionDeny}
	if a == "" || slices.Index(order, b) > slices.Index(order, a) {
		return b
	}
	return a
}

// decideFor returns the action of the policy for dnsName and the machine m that calls from ip.
func (p *policy) decideFor(ctx context.Context, m store.Machine, dnsName, ip string) (config.Action, error) {
	addr, _ := netip.ParseAddr(ip)
	cur, err := p.current(ctx)
	if err != nil {
		return "", err
	}
	return cur.decide(subject{dnsName: dnsName, hostname: m.Hostname, ip: addr, key: m.EnrollmentKey}), nil
}

// authorize returns the state of dnsName for the machine m that calls from ip. If the policy
// gives "manual", the decision of an administrator applies. A name without a decision becomes
// pending.
func (p *policy) authorize(ctx context.Context, m store.Machine, dnsName, ip string) (store.NameState, error) {
	dnsName = strings.ToLower(dnsName)
	action, err := p.decideFor(ctx, m, dnsName, ip)
	switch {
	case err != nil:
		return "", err
	case action == config.ActionAllow:
		return store.NameAllowed, nil
	case action == config.ActionDeny:
		return store.NameDenied, nil
	}
	return store.RequestName(ctx, p.db, m.ID, dnsName, maxPendingNames)
}

// allowed reports whether the machine m that calls from ip can have dnsName now. Unlike
// authorize, it records no pending name.
func (p *policy) allowed(ctx context.Context, m store.Machine, dnsName, ip string) (bool, error) {
	dnsName = strings.ToLower(dnsName)
	action, err := p.decideFor(ctx, m, dnsName, ip)
	switch {
	case err != nil:
		return false, err
	case action == config.ActionAllow:
		return true, nil
	case action == config.ActionDeny:
		return false, nil
	}
	state, err := store.NameStateOf(ctx, p.db, m.ID, dnsName)
	return state == store.NameAllowed, err
}

// matchesCaller reports whether the fields of r that are not about the DNS name match s.
func matchesCaller(r config.Rule, s subject) bool {
	return matchAny(r.Hostnames, func(g string) bool { return glob(g, s.hostname) }) &&
		matchAny(r.CIDRs, func(c netip.Prefix) bool { return s.ip.IsValid() && c.Contains(s.ip.Unmap()) }) &&
		matchAny(r.Keys, func(k string) bool { return k == s.key })
}

// matchName reports whether the name pattern matches the DNS name, label by label:
//   - A label of the pattern is a glob (path.Match) for exactly one label. "*.example.com"
//     matches "a.example.com", but not "a.b.example.com" and not "example.com".
//   - "**" as the first label matches one or more labels. "**.example.com" matches
//     "a.example.com" and "a.b.example.com", but not "example.com".
//
// The first label of a wildcard name ("*.example.com") stands for all labels. If covers is
// false, only the pattern label "*" or "**" matches it: the pattern allows the wildcard itself.
// If covers is true, each pattern label matches it: the pattern matches a name that the
// wildcard covers.
func matchName(pattern, name string, covers bool) bool {
	if name == "" {
		return false
	}
	p, n := strings.Split(pattern, "."), strings.Split(name, ".")
	if p[0] == "**" {
		p = p[1:]
		if len(n) <= len(p) {
			return false
		}
		n = n[len(n)-len(p):] // "**" takes the other labels, the wildcard label included.
	}
	if len(p) != len(n) {
		return false
	}
	for i := range p {
		if n[i] == "*" && i == 0 {
			if covers || p[i] == "*" {
				continue
			}
			return false
		}
		if !glob(p[i], n[i]) {
			return false
		}
	}
	return true
}

// matchAny reports whether one of values matches. An empty list matches everything.
func matchAny[T any](values []T, match func(T) bool) bool {
	return len(values) == 0 || slices.ContainsFunc(values, match)
}

// glob reports whether name matches pattern. The configuration makes sure that the pattern is
// valid and lowercase. In a hostname pattern, a "*" also matches dots.
func glob(pattern, name string) bool {
	ok, _ := path.Match(pattern, name)
	return ok
}
