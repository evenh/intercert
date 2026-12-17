package config

import (
	"errors"
	"fmt"
	"net/netip"
	"path"
	"strings"
)

// RuleSpec is a policy rule as text, from the admin API or the initial configuration of the
// server. ParseRule makes a Rule from it.
type RuleSpec struct {
	Names     []string
	Hostnames []string
	CIDRs     []string
	Keys      []string
	Action    string
}

// ParseRule returns the Rule of spec. It makes the patterns lowercase and returns an error for a
// pattern, an address range or an action that is not valid. It does not make sure that the
// enrollment keys exist.
func ParseRule(spec RuleSpec) (Rule, error) {
	a, err := ParseAction(spec.Action, "")
	if err != nil {
		return Rule{}, err
	}
	rule := Rule{Action: a, Keys: spec.Keys}
	if rule.Names, err = namePatterns(spec.Names); err != nil {
		return Rule{}, err
	}
	if rule.Hostnames, err = globs(spec.Hostnames); err != nil {
		return Rule{}, err
	}
	for _, c := range spec.CIDRs {
		prefix, parseErr := netip.ParsePrefix(c)
		if parseErr != nil {
			return Rule{}, parseErr
		}
		rule.CIDRs = append(rule.CIDRs, prefix.Masked())
	}
	return rule, nil
}

// ParseAction returns s as an action, or def if s is empty. If def is empty, an empty s is an
// error.
func ParseAction(s string, def Action) (Action, error) {
	switch a := Action(strings.ToLower(s)); a {
	case "":
		if def == "" {
			return "", errors.New("the action is missing, use allow, manual or deny")
		}
		return def, nil
	case ActionAllow, ActionManual, ActionDeny:
		return a, nil
	default:
		return "", fmt.Errorf("the action %q is not allow, manual or deny", s)
	}
}

// namePatterns returns the DNS name patterns in lowercase. Each label is a glob for one label.
// Only the first label can be "**", which matches one or more labels.
func namePatterns(patterns []string) ([]string, error) {
	out, err := globs(patterns)
	if err != nil {
		return nil, err
	}
	for _, p := range out {
		for i, label := range strings.Split(p, ".") {
			switch {
			case label == "":
				return nil, fmt.Errorf("the pattern %q has an empty label", p)
			case strings.Contains(label, "**") && (label != "**" || i > 0):
				return nil, fmt.Errorf("the pattern %q can have \"**\" only as its first label", p)
			case strings.Contains(label, "/"):
				return nil, fmt.Errorf("the pattern %q has a \"/\"", p)
			}
		}
	}
	return out, nil
}

// globs returns the patterns in lowercase. It returns an error for a pattern that is not valid.
func globs(patterns []string) ([]string, error) {
	out := make([]string, 0, len(patterns))
	for _, p := range patterns {
		p = strings.ToLower(p)
		if _, err := path.Match(p, ""); err != nil {
			return nil, fmt.Errorf("the pattern %q is not valid: %w", p, err)
		}
		out = append(out, p)
	}
	return out, nil
}
