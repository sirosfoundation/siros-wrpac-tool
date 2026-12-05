package clientspec

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// legacyFingerprint is what testdata/legacy/legacy.yaml hashed to before
// templates existed. It must not move: a changed fingerprint re-issues and
// revokes every unchanged client on the next apply.
const legacyFingerprint = "ad22b08cee902fd7c483d74ba9934ca15aeeed7d405298ae4cf3af28eb257f4d"

func TestFingerprintOfALegacySpecIsUnchanged(t *testing.T) {
	s, err := LoadFile("testdata/legacy/legacy.yaml", nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := s.Fingerprint(); got != legacyFingerprint {
		t.Fatalf("legacy fingerprint moved: got %s, want %s", got, legacyFingerprint)
	}
}

const ageTemplate = `description: age verification only
entitlements:
  - https://uri.etsi.org/19475/Entitlement/Service_Provider
credentials:
  - doctype: eu.europa.ec.eudi.pid.1
    claims:
      - [eu.europa.ec.eudi.pid.1, age_over_18]
  - vct: urn:eudi:pid:1
    claims:
      - [age_equal_or_over, "18"]
purpose:
  - lang: en
    value: Check that the customer is an adult
srv_description:
  - lang: en
    value: Age check
privacy_policy: https://registrar.example.org/privacy
`

const memberSpec = `name: Corner Shop
organization: Corner Shop AB
identifier: LEISE-CORNER00SHOP000001
country: SE
support_uri: https://shop.example.org/support
csr: shop.csr
template: age-check
`

func writeTemplate(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name+".yaml"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

// loadMember writes the template and the member spec and loads the spec.
func loadMember(t *testing.T, template, spec string) (*Spec, error) {
	t.Helper()
	root := t.TempDir()
	tdir := filepath.Join(root, "templates")
	writeTemplate(t, tdir, "age-check", template)
	cdir := filepath.Join(root, "clients")
	if err := os.MkdirAll(cdir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeCSR(t, cdir, "shop")
	path := writeSpec(t, cdir, "shop", spec)
	templates, err := LoadTemplates(tdir)
	if err != nil {
		return nil, err
	}
	return LoadFile(path, templates)
}

func TestTemplateProvidesThePolicy(t *testing.T) {
	s, err := loadMember(t, ageTemplate, memberSpec)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Entitlements) != 1 || s.Entitlements[0] != EntitlementServiceProvider {
		t.Errorf("entitlements: %v", s.Entitlements)
	}
	if len(s.Credentials) != 2 || s.Credentials[0].Format() != "mso_mdoc" || s.Credentials[1].Format() != "dc+sd-jwt" {
		t.Errorf("credentials: %+v", s.Credentials)
	}
	if s.PrivacyPolicy != "https://registrar.example.org/privacy" || len(s.Purpose) != 1 || len(s.SrvDescription) != 1 {
		t.Errorf("descriptive defaults not taken: %+v", s)
	}
	if s.ResolvedTemplate() == nil || s.TemplateFingerprint() == "" {
		t.Error("the resolved template is not recorded")
	}
}

func TestSpecOverridesDescriptiveFields(t *testing.T) {
	s, err := loadMember(t, ageTemplate, memberSpec+`privacy_policy: https://shop.example.org/privacy
srv_description:
  - lang: sv
    value: Hörnbutiken
`)
	if err != nil {
		t.Fatal(err)
	}
	if s.PrivacyPolicy != "https://shop.example.org/privacy" || s.SrvDescription[0].Lang != "sv" {
		t.Errorf("spec overrides not applied: %+v", s)
	}
}

func TestSpecMayNotSetPolicyBesideATemplate(t *testing.T) {
	for name, extra := range map[string]string{
		"credentials":  "credentials:\n  - vct: urn:eudi:pid:1\n    claims: [[given_name]]\n",
		"entitlements": "entitlements:\n  - " + EntitlementServiceProvider + "\n",
		"purpose":      "purpose:\n  - lang: en\n    value: more\n",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := loadMember(t, ageTemplate, memberSpec+extra)
			if err == nil || !strings.Contains(err.Error(), "come from the template") {
				t.Fatalf("want a refusal, got %v", err)
			}
		})
	}
}

func TestUnknownTemplateIsRefused(t *testing.T) {
	_, err := loadMember(t, ageTemplate, strings.Replace(memberSpec, "age-check", "nope", 1))
	if err == nil || !strings.Contains(err.Error(), `unknown template "nope"`) {
		t.Fatalf("got %v", err)
	}
}

func TestTemplateEditMovesTheMemberFingerprint(t *testing.T) {
	base, err := loadMember(t, ageTemplate, memberSpec)
	if err != nil {
		t.Fatal(err)
	}
	// Edit the template in place and reload the same spec (same CSR key).
	edited := strings.Replace(ageTemplate, "age_over_18]", "age_over_18]\n      - [eu.europa.ec.eudi.pid.1, portrait]", 1)
	root := filepath.Dir(filepath.Dir(base.Path()))
	writeTemplate(t, filepath.Join(root, "templates"), "age-check", edited)
	templates, err := LoadTemplates(filepath.Join(root, "templates"))
	if err != nil {
		t.Fatal(err)
	}
	after, err := LoadFile(base.Path(), templates)
	if err != nil {
		t.Fatal(err)
	}
	if after.Fingerprint() == base.Fingerprint() {
		t.Error("widening the template must change the member's fingerprint")
	}
	if after.TemplateFingerprint() == base.TemplateFingerprint() {
		t.Error("widening the template must change the template fingerprint")
	}

	// The description is for maintainers: editing it re-issues nothing.
	writeTemplate(t, filepath.Join(root, "templates"), "age-check",
		strings.Replace(ageTemplate, "age verification only", "reworded", 1))
	templates, err = LoadTemplates(filepath.Join(root, "templates"))
	if err != nil {
		t.Fatal(err)
	}
	reworded, err := LoadFile(base.Path(), templates)
	if err != nil {
		t.Fatal(err)
	}
	if reworded.Fingerprint() != base.Fingerprint() {
		t.Error("a description edit must not change the member's fingerprint")
	}
}

func TestPolicyValidation(t *testing.T) {
	cases := map[string]struct{ template, spec, want string }{
		"grant without claims": {
			strings.Replace(ageTemplate, "    claims:\n      - [eu.europa.ec.eudi.pid.1, age_over_18]\n", "", 1), memberSpec, "lists no claims",
		},
		"mdoc path of one element": {
			strings.Replace(ageTemplate, "[eu.europa.ec.eudi.pid.1, age_over_18]", "[age_over_18]", 1), memberSpec, "[namespace, element]",
		},
		"empty path element": {
			strings.Replace(ageTemplate, `[age_equal_or_over, "18"]`, `[age_equal_or_over, ""]`, 1), memberSpec, "empty path element",
		},
		"credentials without Service_Provider": {
			strings.Replace(ageTemplate, "Service_Provider", "PID_Provider", 1), memberSpec, "Service_Provider entitlement",
		},
		"privacy policy not https": {
			strings.Replace(ageTemplate, "https://registrar.example.org/privacy", "http://registrar.example.org/privacy", 1), memberSpec, "https URL",
		},
		"no privacy policy": {
			strings.Replace(ageTemplate, "privacy_policy: https://registrar.example.org/privacy\n", "", 1), memberSpec, "privacy_policy is required",
		},
		"no purpose": {
			strings.Replace(ageTemplate, "purpose:\n  - lang: en\n    value: Check that the customer is an adult\n", "", 1), memberSpec, "purpose is required",
		},
		"unmapped identifier prefix": {
			ageTemplate, strings.Replace(memberSpec, "LEISE-", "PSDSE-", 1), "identifier type mapping",
		},
		"unknown template field": {
			ageTemplate + "colour: blue\n", memberSpec, "field colour not found",
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := loadMember(t, c.template, c.spec)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want an error containing %q, got %v", c.want, err)
			}
		})
	}
}

func TestMissingTemplatesDirectoryIsEmpty(t *testing.T) {
	ts, err := LoadTemplates(filepath.Join(t.TempDir(), "absent"))
	if err != nil || len(ts) != 0 {
		t.Fatalf("got %v, %v", ts, err)
	}
}

func TestIdentifierType(t *testing.T) {
	for id, want := range map[string]string{
		"LEIXG-529900T8BM49AURSDO55": "http://data.europa.eu/eudi/id/LEI",
		"VATSE-556677889901":         "http://data.europa.eu/eudi/id/VATIN",
		"NTRSE-5566778899":           "http://data.europa.eu/eudi/id/EUID",
	} {
		s := &Spec{Identifier: id}
		if got, ok := s.IdentifierType(); !ok || got != want {
			t.Errorf("%s: got %q %v, want %q", id, got, ok, want)
		}
	}
	natural := &Spec{Identifier: "TINSE-198001011234", SubjectKind: "natural"}
	if got, ok := natural.IdentifierType(); !ok || got != "http://data.europa.eu/eudi/id/TIN" {
		t.Errorf("natural TIN: got %q %v", got, ok)
	}
	if _, ok := (&Spec{Identifier: "LEIXG"}).IdentifierType(); ok {
		t.Error("a too-short identifier must not map")
	}
}
