package clientspec

import (
	"fmt"
	"net/url"
	"sort"
	"strings"
)

// SANs are a service's own subjectAltNames: the names its OpenID4VP client
// identifier (x509_san_dns, x509_san_uri) is checked against.
type SANs struct {
	DNS []string `yaml:"dns,omitempty" json:"dns,omitempty"`
	URI []string `yaml:"uri,omitempty" json:"uri,omitempty"`
}

// Empty reports whether no SAN is set.
func (s SANs) Empty() bool { return len(s.DNS) == 0 && len(s.URI) == 0 }

// names returns the SANs in their matching form: "dns:<name>" and "uri:<uri>".
func (s SANs) names() []string {
	out := make([]string, 0, len(s.DNS)+len(s.URI))
	for _, d := range s.DNS {
		out = append(out, "dns:"+d)
	}
	for _, u := range s.URI {
		out = append(out, "uri:"+u)
	}
	return out
}

func (s SANs) validate(owner string) error {
	for _, d := range s.DNS {
		if d == "" || d != strings.ToLower(d) || strings.HasSuffix(d, ".") ||
			strings.ContainsAny(d, "*/: ") || !strings.Contains(d, ".") {
			return fmt.Errorf("clientspec: %s: sans.dns %q must be a lower-case fully qualified name without a trailing dot or wildcard", owner, d)
		}
	}
	for _, raw := range s.URI {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme == "" || u.Host == "" || strings.Contains(raw, "*") {
			return fmt.Errorf("clientspec: %s: sans.uri %q must be an absolute URI with a host and no wildcard", owner, raw)
		}
	}
	return nil
}

// defaultServiceIdentifier is the service identifier a spec with SANs gets
// when it sets none: its first URI SAN, else its first DNS SAN as an RFC
// 4501 dns: URI.
func (s SANs) defaultServiceIdentifier() string {
	if len(s.URI) > 0 {
		return s.URI[0]
	}
	if len(s.DNS) > 0 {
		return "dns:" + s.DNS[0]
	}
	return ""
}

// sanPattern is one entry of a template's match list.
//
//	"*"                       any SAN: the default template
//	"dns:shop.example.org"    exactly that name
//	"dns:*.example.org"       any name under example.org, not the apex
//	"uri:https://x.example/a" exactly that URI
//	"uri:https://x.example/*" any URI starting with https://x.example/
type sanPattern struct {
	raw    string
	exact  bool
	prefix string // literal part for wildcard patterns
	suffix string
}

// exactScore outranks every wildcard pattern.
const exactScore = 1 << 30

// score is how specific a match is, or -1 when the pattern does not match.
// Exact beats any wildcard, a longer literal beats a shorter one, and "*"
// scores zero.
func (p sanPattern) score(name string) int {
	switch {
	case p.raw == "*":
		return 0
	case p.exact:
		if name == p.raw {
			return exactScore
		}
	case p.suffix != "":
		if strings.HasPrefix(name, "dns:") && strings.HasSuffix(name, p.suffix) {
			return len(p.suffix)
		}
	default:
		if strings.HasPrefix(name, p.prefix) && len(name) > len(p.prefix) {
			return len(p.prefix)
		}
	}
	return -1
}

func parseSANPattern(owner, raw string) (sanPattern, error) {
	bad := func(why string) (sanPattern, error) {
		return sanPattern{}, fmt.Errorf("clientspec: %s: match %q: %s", owner, raw, why)
	}
	if raw == "*" {
		return sanPattern{raw: raw}, nil
	}
	switch {
	case strings.HasPrefix(raw, "dns:"):
		name := strings.TrimPrefix(raw, "dns:")
		if strings.HasPrefix(name, "*.") {
			rest := name[1:] // ".example.org"
			if strings.Contains(rest, "*") || !strings.Contains(rest[1:], ".") || rest != strings.ToLower(rest) {
				return bad("a dns wildcard is *.<lower-case domain with at least two labels>")
			}
			return sanPattern{raw: raw, suffix: rest}, nil
		}
		if strings.Contains(name, "*") {
			return bad("a dns wildcard may only be a leading *.")
		}
		if err := (SANs{DNS: []string{name}}).validate(owner); err != nil {
			return bad("not a valid name")
		}
		return sanPattern{raw: raw, exact: true}, nil
	case strings.HasPrefix(raw, "uri:"):
		uri := strings.TrimPrefix(raw, "uri:")
		if strings.HasSuffix(uri, "*") {
			lit := strings.TrimSuffix(uri, "*")
			u, err := url.Parse(lit)
			if strings.Contains(lit, "*") || err != nil || u.Scheme == "" || u.Host == "" || !strings.HasSuffix(lit, "/") {
				return bad("a uri wildcard is <absolute URI ending in />*")
			}
			return sanPattern{raw: raw, prefix: "uri:" + lit}, nil
		}
		if err := (SANs{URI: []string{uri}}).validate(owner); err != nil {
			return bad("not a valid URI")
		}
		return sanPattern{raw: raw, exact: true}, nil
	}
	return bad(`must be "*", "dns:..." or "uri:..."`)
}

// templateMatch is the best match a template has for one SAN.
func (t *Template) bestScore(name string) int {
	best := -1
	for _, p := range t.patterns {
		if s := p.score(name); s > best {
			best = s
		}
	}
	return best
}

// selectTemplate picks the template for a spec's SANs: for each SAN the
// template with the most specific match (exact, then the longest pattern,
// then "*"). Every SAN must select the same template, and no SAN may be
// claimed by two templates at the same specificity.
func selectTemplate(owner string, sans SANs, templates Templates) (*Template, error) {
	names := sans.names()
	if len(names) == 0 {
		return nil, nil
	}
	tnames := make([]string, 0, len(templates))
	for n := range templates {
		tnames = append(tnames, n)
	}
	sort.Strings(tnames)

	var chosen *Template
	for _, name := range names {
		best, bestScore := []*Template(nil), -1
		for _, tn := range tnames {
			t := templates[tn]
			s := t.bestScore(name)
			switch {
			case s < 0:
			case s > bestScore:
				best, bestScore = []*Template{t}, s
			case s == bestScore:
				best = append(best, t)
			}
		}
		switch {
		case len(best) == 0:
			return nil, fmt.Errorf("clientspec: %s: no template matches %s", owner, name)
		case len(best) > 1:
			return nil, fmt.Errorf("clientspec: %s: %s matches templates %s and %s equally; make one pattern more specific", owner, name, best[0].name, best[1].name)
		}
		if chosen != nil && chosen != best[0] {
			return nil, fmt.Errorf("clientspec: %s: its SANs select different templates (%s and %s); split it into one spec per service, or name a template that matches all of them", owner, chosen.name, best[0].name)
		}
		chosen = best[0]
	}
	return chosen, nil
}

// covers reports whether a template with a match list matches every SAN. A
// template without a match list is assigned by name only and covers any.
func (t *Template) covers(sans SANs) (bool, string) {
	if len(t.patterns) == 0 {
		return true, ""
	}
	for _, name := range sans.names() {
		if t.bestScore(name) < 0 {
			return false, name
		}
	}
	return true, ""
}
