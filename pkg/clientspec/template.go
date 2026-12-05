package clientspec

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// EntitlementServiceProvider is the TS 119 475 entitlement of a relying party
// that requests attestations from wallets. Only such a party has a
// `credentials` list (Table 9) of what it may request.
const EntitlementServiceProvider = "https://uri.etsi.org/19475/Entitlement/Service_Provider"

// LangString is one localised text (TS 119 475 B.2.6 MultiLangString).
type LangString struct {
	Lang  string `yaml:"lang" json:"lang"`
	Value string `yaml:"value" json:"value"`
}

// CredentialGrant is one credential a service provider is registered to
// request, and the claims within it (TS 119 475 Table 9, a DCQL credential
// query). Exactly one of VCT or DocType is set; the format follows from which.
//
// Every grant lists its claims. A grant without claims would authorise the
// whole credential, which an attribute-level check cannot represent.
type CredentialGrant struct {
	VCT     string `yaml:"vct,omitempty" json:"vct,omitempty"`
	DocType string `yaml:"doctype,omitempty" json:"doctype,omitempty"`
	// Claims are DCQL claim paths: ["given_name"], ["address", "country"],
	// or for an mdoc [namespace, element].
	Claims [][]string `yaml:"claims" json:"claims"`
}

// Format returns the credential format the grant names.
func (c CredentialGrant) Format() string {
	if c.DocType != "" {
		return "mso_mdoc"
	}
	return "dc+sd-jwt"
}

func (c CredentialGrant) validate(owner string, i int) error {
	if (c.VCT == "") == (c.DocType == "") {
		return fmt.Errorf("clientspec: %s: credentials[%d] needs exactly one of vct or doctype", owner, i)
	}
	if len(c.Claims) == 0 {
		return fmt.Errorf("clientspec: %s: credentials[%d] lists no claims; a grant must name the claims it allows", owner, i)
	}
	for j, path := range c.Claims {
		if len(path) == 0 {
			return fmt.Errorf("clientspec: %s: credentials[%d].claims[%d] is an empty path", owner, i, j)
		}
		for _, element := range path {
			if element == "" {
				return fmt.Errorf("clientspec: %s: credentials[%d].claims[%d] has an empty path element", owner, i, j)
			}
		}
		// An mdoc claim is addressed as [namespace, element identifier].
		if c.DocType != "" && len(path) != 2 {
			return fmt.Errorf("clientspec: %s: credentials[%d].claims[%d]: an mso_mdoc claim path is [namespace, element], got %d elements", owner, i, j, len(path))
		}
	}
	return nil
}

// Template is a named registration policy shared by a category of relying
// parties. A spec that names a template takes its entitlements, credentials
// and purpose from it, and may not set them itself: the template is the
// policy, and a member of the category cannot widen it. The descriptive
// fields (srv_description, privacy_policy, info_uri) are defaults a spec may
// override.
//
// Each member still gets its own registration certificate, minted from the
// template: the certificate's sub must be the member's own identifier, the
// one its access certificate carries.
type Template struct {
	// Description is for the people maintaining the registry; it is not
	// part of any certificate.
	Description string `yaml:"description,omitempty"`

	// Match lists the SANs this template covers: exact names, wildcard
	// patterns, or "*" for the default template (see sanPattern). A spec
	// with SANs and no policy of its own takes the template whose pattern
	// matches its SANs most specifically. A spec naming this template must
	// have SANs that all match. Without a match list a template is assigned
	// by name only.
	Match []string `yaml:"match,omitempty"`

	Entitlements []string          `yaml:"entitlements"`
	Credentials  []CredentialGrant `yaml:"credentials,omitempty"`
	Purpose      []LangString      `yaml:"purpose,omitempty"`

	SrvDescription []LangString `yaml:"srv_description,omitempty"`
	PrivacyPolicy  string       `yaml:"privacy_policy,omitempty"`
	InfoURI        string       `yaml:"info_uri,omitempty"`

	name     string
	path     string
	patterns []sanPattern
}

// Name returns the template's name: its filename stem.
func (t *Template) Name() string { return t.name }

// Path returns the file the template was read from.
func (t *Template) Path() string { return t.path }

// Fingerprint is a stable hash of everything in the template that can reach a
// certificate. It lets a plan say that a re-issue comes from a template edit.
func (t *Template) Fingerprint() string {
	ents := append([]string(nil), t.Entitlements...)
	sort.Strings(ents)
	raw, err := json.Marshal(struct {
		Entitlements   []string          `json:"entitlements"`
		Credentials    []CredentialGrant `json:"credentials"`
		Purpose        []LangString      `json:"purpose"`
		SrvDescription []LangString      `json:"srv_description"`
		PrivacyPolicy  string            `json:"privacy_policy"`
		InfoURI        string            `json:"info_uri"`
	}{ents, t.Credentials, t.Purpose, t.SrvDescription, t.PrivacyPolicy, t.InfoURI})
	if err != nil {
		panic(fmt.Sprintf("clientspec: template fingerprint marshal: %v", err))
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// Templates indexes templates by name.
type Templates map[string]*Template

// LoadTemplates reads every *.yaml and *.yml file in dir as a template named
// after its filename stem. A missing directory is an empty set.
func LoadTemplates(dir string) (Templates, error) {
	out := Templates{}
	if dir == "" {
		return out, nil
	}
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return out, nil
	}
	if err != nil {
		return nil, fmt.Errorf("clientspec: read templates %s: %w", dir, err)
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(e.Name()))
		if ext != ".yaml" && ext != ".yml" {
			continue
		}
		name := strings.TrimSuffix(e.Name(), filepath.Ext(e.Name()))
		if prev, dup := out[name]; dup {
			return nil, fmt.Errorf("clientspec: template %q declared by both %s and %s", name, prev.path, filepath.Join(dir, e.Name()))
		}
		t, err := loadTemplate(filepath.Join(dir, e.Name()), name)
		if err != nil {
			return nil, err
		}
		out[name] = t
	}
	return out, nil
}

func loadTemplate(path, name string) (*Template, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("clientspec: read template %s: %w", path, err)
	}
	t := &Template{name: name, path: path}
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	dec.KnownFields(true)
	if err := dec.Decode(t); err != nil {
		return nil, fmt.Errorf("clientspec: parse template %s: %w", path, err)
	}
	owner := "template " + name
	if len(t.Entitlements) == 0 {
		return nil, fmt.Errorf("clientspec: %s: at least one entitlement is required", owner)
	}
	if err := validatePolicy(owner, t.Entitlements, t.Credentials, t.Purpose); err != nil {
		return nil, err
	}
	if err := validateDescriptive(owner, t.SrvDescription, t.PrivacyPolicy, t.InfoURI); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, raw := range t.Match {
		if seen[raw] {
			return nil, fmt.Errorf("clientspec: %s: match %q is listed twice", owner, raw)
		}
		seen[raw] = true
		p, err := parseSANPattern(owner, raw)
		if err != nil {
			return nil, err
		}
		t.patterns = append(t.patterns, p)
	}
	return t, nil
}

// matchesOnlyDefault reports whether the template's only pattern is "*".
func (t *Template) matchesOnlyDefault() bool {
	return len(t.patterns) == 1 && t.patterns[0].raw == "*"
}

// applyTemplate resolves a spec's template into the spec: the one it names,
// or else, for a spec with SANs and no policy of its own, the one its SANs
// select.
func (s *Spec) applyTemplate(templates Templates) error {
	if s.Template == "" {
		// A spec that states its own policy is reviewed as such and is not
		// matched against templates.
		if len(s.Entitlements) > 0 || len(s.Credentials) > 0 || len(s.Purpose) > 0 {
			return nil
		}
		t, err := selectTemplate(s.ID, s.SANs, templates)
		if err != nil || t == nil {
			return err
		}
		s.Template = t.name
	}
	t, ok := templates[s.Template]
	if !ok {
		return fmt.Errorf("clientspec: %s: unknown template %q", s.ID, s.Template)
	}
	// A template that restricts its SANs cannot be named by a spec outside
	// them: that would put a verifier in a category its names do not belong to.
	if ok, name := t.covers(s.SANs); !ok {
		return fmt.Errorf("clientspec: %s: template %q does not match its SAN %s", s.ID, s.Template, name)
	}
	if len(t.patterns) > 0 && !t.matchesOnlyDefault() && s.SANs.Empty() {
		return fmt.Errorf("clientspec: %s: template %q is restricted by SAN, so the spec must list its sans", s.ID, s.Template)
	}
	// The template is the policy. A spec that also set policy fields would
	// either be ignored or widen the category; both are mistakes to refuse.
	if len(s.Entitlements) > 0 || len(s.Credentials) > 0 || len(s.Purpose) > 0 {
		return fmt.Errorf("clientspec: %s: names template %q, so entitlements, credentials and purpose come from the template and may not be set in the spec", s.ID, s.Template)
	}
	s.Entitlements = append([]string(nil), t.Entitlements...)
	s.Credentials = append([]CredentialGrant(nil), t.Credentials...)
	s.Purpose = append([]LangString(nil), t.Purpose...)
	if len(s.SrvDescription) == 0 {
		s.SrvDescription = append([]LangString(nil), t.SrvDescription...)
	}
	if s.PrivacyPolicy == "" {
		s.PrivacyPolicy = t.PrivacyPolicy
	}
	if s.InfoURI == "" {
		s.InfoURI = t.InfoURI
	}
	s.template = t
	return nil
}

// validatePolicy checks the requesting side of a registration: what may be
// requested, and why.
func validatePolicy(owner string, entitlements []string, creds []CredentialGrant, purpose []LangString) error {
	for i, c := range creds {
		if err := c.validate(owner, i); err != nil {
			return err
		}
	}
	if len(creds) > 0 {
		sp := false
		for _, e := range entitlements {
			if e == EntitlementServiceProvider {
				sp = true
			}
		}
		if !sp {
			return fmt.Errorf("clientspec: %s: credentials require the Service_Provider entitlement (TS 119 475 Table 9)", owner)
		}
	}
	return validateLangStrings(owner, "purpose", purpose)
}

// validateDescriptive checks the fields a wallet shows the user.
func validateDescriptive(owner string, srv []LangString, privacyPolicy, infoURI string) error {
	if err := validateLangStrings(owner, "srv_description", srv); err != nil {
		return err
	}
	for name, v := range map[string]string{"privacy_policy": privacyPolicy, "info_uri": infoURI} {
		if v == "" {
			continue
		}
		u, err := url.Parse(v)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return fmt.Errorf("clientspec: %s: %s must be an https URL, got %q", owner, name, v)
		}
	}
	return nil
}

func validateLangStrings(owner, field string, list []LangString) error {
	for i, l := range list {
		if l.Lang == "" || l.Value == "" {
			return fmt.Errorf("clientspec: %s: %s[%d] needs both lang and value", owner, field, i)
		}
	}
	return nil
}

// identifierTypes maps the initial characters of an EN 319 412-1 semantic
// identifier to the TS 119 475 B.2.5 identifier type URI: Table 2 for legal
// persons, Table 4 for natural persons. Table 2 maps both VATIN and TIN to
// "VAT"; VATIN is taken.
var identifierTypes = map[string]map[string]string{
	"legal": {
		"EOR": "http://data.europa.eu/eudi/id/EORI-No",
		"LEI": "http://data.europa.eu/eudi/id/LEI",
		"NTR": "http://data.europa.eu/eudi/id/EUID",
		"VAT": "http://data.europa.eu/eudi/id/VATIN",
		"EXC": "http://data.europa.eu/eudi/id/Excise",
	},
	"natural": {
		"TIN": "http://data.europa.eu/eudi/id/TIN",
	},
}

// IdentifierType returns the TS 119 475 B.2.5 type URI of the spec's
// semantic identifier, and false when its initial characters have none.
func (s *Spec) IdentifierType() (string, bool) {
	if len(s.Identifier) < 6 || s.Identifier[5] != '-' {
		return "", false
	}
	t, ok := identifierTypes[s.subjectKind()][s.Identifier[:3]]
	return t, ok
}
