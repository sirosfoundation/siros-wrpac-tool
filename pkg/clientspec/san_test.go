package clientspec

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// policyTemplate returns a valid template body with the given match list.
func policyTemplate(claim string, match ...string) string {
	body := ""
	if len(match) > 0 {
		body = "match:\n"
		for _, m := range match {
			body += "  - \"" + m + "\"\n"
		}
	}
	return body + `entitlements:
  - https://uri.etsi.org/19475/Entitlement/Service_Provider
credentials:
  - vct: urn:eudi:pid:1
    claims:
      - [` + claim + `]
purpose:
  - lang: en
    value: test
srv_description:
  - lang: en
    value: test
privacy_policy: https://registrar.example.org/privacy
`
}

const sanSpecHead = `name: Service
organization: Umbrella AB
identifier: LEISE-UMBRELLA0000000001
country: SE
support_uri: https://umbrella.example.org/support
csr: svc.csr
`

// loadWithTemplates writes the templates and one spec, and loads the spec.
func loadWithTemplates(t *testing.T, templates map[string]string, spec string) (*Spec, error) {
	t.Helper()
	root := t.TempDir()
	tdir := filepath.Join(root, "templates")
	for name, body := range templates {
		writeTemplate(t, tdir, name, body)
	}
	cdir := filepath.Join(root, "clients")
	if err := os.MkdirAll(cdir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeCSR(t, cdir, "svc")
	path := writeSpec(t, cdir, "svc", spec)
	ts, err := LoadTemplates(tdir)
	if err != nil {
		return nil, err
	}
	return LoadFile(path, ts)
}

var categoryTemplates = map[string]string{
	"default": policyTemplate("age_equal_or_over", "*"),
	"schools": policyTemplate("given_name", "dns:*.schools.example"),
	"special": policyTemplate("family_name", "dns:a.schools.example"),
	"portal":  policyTemplate("birthdate", "uri:https://portal.example/verifiers/"+"*"),
	"manual":  policyTemplate("nationality"),
}

func TestSANsSelectTheMostSpecificTemplate(t *testing.T) {
	for sans, want := range map[string]string{
		"dns: [a.schools.example]":                      "special", // exact beats wildcard
		"dns: [b.schools.example]":                      "schools", // wildcard beats default
		"dns: [deep.b.schools.example]":                 "schools", // multi-label under the domain
		"dns: [shop.example.org]":                       "default", // only * matches
		"uri: [\"https://portal.example/verifiers/x\"]": "portal",
	} {
		t.Run(sans, func(t *testing.T) {
			s, err := loadWithTemplates(t, categoryTemplates, sanSpecHead+"sans:\n  "+sans+"\n")
			if err != nil {
				t.Fatal(err)
			}
			if s.Template != want {
				t.Fatalf("selected %q, want %q", s.Template, want)
			}
			if len(s.Credentials) != 1 {
				t.Errorf("the selected template's policy was not applied: %+v", s.Credentials)
			}
		})
	}
}

func TestTheApexIsNotUnderItsWildcard(t *testing.T) {
	s, err := loadWithTemplates(t, categoryTemplates, sanSpecHead+"sans:\n  dns: [schools.example]\n")
	if err != nil {
		t.Fatal(err)
	}
	if s.Template != "default" {
		t.Fatalf("schools.example selected %q; *.schools.example must not match the apex", s.Template)
	}
}

func TestSelectionRefusals(t *testing.T) {
	noDefault := map[string]string{"schools": categoryTemplates["schools"]}
	tie := map[string]string{
		"one": policyTemplate("given_name", "dns:*.schools.example"),
		"two": policyTemplate("family_name", "dns:*.schools.example"),
	}
	cases := map[string]struct {
		templates map[string]string
		spec      string
		want      string
	}{
		"nothing matches":     {noDefault, sanSpecHead + "sans:\n  dns: [shop.example.org]\n", "no template matches dns:shop.example.org"},
		"equal claim":         {tie, sanSpecHead + "sans:\n  dns: [b.schools.example]\n", "equally"},
		"mixed categories":    {categoryTemplates, sanSpecHead + "sans:\n  dns: [b.schools.example, shop.example.org]\n", "select different templates"},
		"named, not covered":  {categoryTemplates, sanSpecHead + "template: schools\nsans:\n  dns: [shop.example.org]\n", `template "schools" does not match its SAN dns:shop.example.org`},
		"restricted, no SANs": {categoryTemplates, sanSpecHead + "template: schools\n", "must list its sans"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := loadWithTemplates(t, c.templates, c.spec)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want an error containing %q, got %v", c.want, err)
			}
		})
	}
}

func TestNamedTemplatesStillWork(t *testing.T) {
	// A template without a match list is assigned by name, SANs or not.
	s, err := loadWithTemplates(t, categoryTemplates, sanSpecHead+"template: manual\nsans:\n  dns: [shop.example.org]\n")
	if err != nil || s.Template != "manual" {
		t.Fatalf("got %v, %v", s, err)
	}
	// The default template may be named by a spec without SANs.
	s, err = loadWithTemplates(t, categoryTemplates, sanSpecHead+"template: default\n")
	if err != nil || s.Template != "default" {
		t.Fatalf("got %v, %v", s, err)
	}
}

func TestOwnPolicyIsNotMatched(t *testing.T) {
	s, err := loadWithTemplates(t, categoryTemplates, sanSpecHead+`sans:
  dns: [shop.example.org]
entitlements:
  - https://uri.etsi.org/19475/Entitlement/Service_Provider
credentials:
  - vct: urn:eudi:pid:1
    claims: [[given_name]]
purpose:
  - lang: en
    value: own
srv_description:
  - lang: en
    value: own
privacy_policy: https://shop.example.org/privacy
`)
	if err != nil {
		t.Fatal(err)
	}
	if s.Template != "" || s.Credentials[0].Claims[0][0] != "given_name" {
		t.Fatalf("a spec with its own policy was matched to %q", s.Template)
	}
}

func TestServiceIdentifierDefaults(t *testing.T) {
	for sans, want := range map[string]string{
		"dns: [shop.example.org]": "dns:shop.example.org",
		"dns: [shop.example.org]\n  uri: [\"https://shop.example.org/v\"]": "https://shop.example.org/v",
	} {
		s, err := loadWithTemplates(t, categoryTemplates, sanSpecHead+"sans:\n  "+sans+"\n")
		if err != nil {
			t.Fatal(err)
		}
		if s.ServiceIdentifier != want {
			t.Errorf("%s: service identifier %q, want %q", sans, s.ServiceIdentifier, want)
		}
	}
	s, err := loadWithTemplates(t, categoryTemplates, sanSpecHead+"sans:\n  dns: [shop.example.org]\nservice_identifier: urn:example:shop\n")
	if err != nil || s.ServiceIdentifier != "urn:example:shop" {
		t.Fatalf("explicit service identifier: %v, %v", s, err)
	}
}

func TestSelectionChangeMovesTheFingerprint(t *testing.T) {
	spec := sanSpecHead + "sans:\n  dns: [b.schools.example]\n"
	root := t.TempDir()
	tdir := filepath.Join(root, "templates")
	writeTemplate(t, tdir, "default", categoryTemplates["default"])
	cdir := filepath.Join(root, "clients")
	_ = os.MkdirAll(cdir, 0o755)
	writeCSR(t, cdir, "svc")
	path := writeSpec(t, cdir, "svc", spec)
	ts, _ := LoadTemplates(tdir)
	before, err := LoadFile(path, ts)
	if err != nil {
		t.Fatal(err)
	}
	// A more specific template appears: the spec moves to it and is re-issued.
	writeTemplate(t, tdir, "schools", categoryTemplates["schools"])
	ts, _ = LoadTemplates(tdir)
	after, err := LoadFile(path, ts)
	if err != nil {
		t.Fatal(err)
	}
	if before.Template != "default" || after.Template != "schools" || before.Fingerprint() == after.Fingerprint() {
		t.Fatalf("selection %q -> %q, fingerprint changed: %v", before.Template, after.Template, before.Fingerprint() != after.Fingerprint())
	}
}

func TestSANChangeMovesTheFingerprint(t *testing.T) {
	root := t.TempDir()
	tdir := filepath.Join(root, "templates")
	writeTemplate(t, tdir, "default", categoryTemplates["default"])
	cdir := filepath.Join(root, "clients")
	_ = os.MkdirAll(cdir, 0o755)
	writeCSR(t, cdir, "svc")
	ts, _ := LoadTemplates(tdir)
	path := writeSpec(t, cdir, "svc", sanSpecHead+"sans:\n  dns: [shop.example.org]\n  uri: [\"https://shop.example.org/v\"]\n")
	before, err := LoadFile(path, ts)
	if err != nil {
		t.Fatal(err)
	}
	// Same template, same service identifier (the URI SAN): only the DNS
	// SAN changes, and the certificate naming it must be re-issued.
	writeSpec(t, cdir, "svc", sanSpecHead+"sans:\n  dns: [shop2.example.org]\n  uri: [\"https://shop.example.org/v\"]\n")
	after, err := LoadFile(path, ts)
	if err != nil {
		t.Fatal(err)
	}
	if before.Fingerprint() == after.Fingerprint() {
		t.Fatal("a SAN change must change the fingerprint")
	}
}

func TestPatternAndSANValidation(t *testing.T) {
	for _, bad := range []string{"dns:a*.x.org", "dns:*.org", "dns:*.X.org", "uri:https://x.example*", "uri:*", "foo", "dns:*.*.x.org"} {
		_, err := loadWithTemplates(t, map[string]string{"t": policyTemplate("given_name", bad)}, sanSpecHead+"template: t\n")
		if err == nil || !strings.Contains(err.Error(), "match") {
			t.Errorf("pattern %q: want a match error, got %v", bad, err)
		}
	}
	for _, bad := range []string{"dns: [Shop.example.org]", "dns: [shop.example.org.]", "dns: [\"*.example.org\"]", "dns: [localhost]", "uri: [\"/relative\"]"} {
		_, err := loadWithTemplates(t, categoryTemplates, sanSpecHead+"template: default\nsans:\n  "+bad+"\n")
		if err == nil || !strings.Contains(err.Error(), "sans.") {
			t.Errorf("sans %q: want a sans error, got %v", bad, err)
		}
	}
}
