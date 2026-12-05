package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sirosfoundation/siros-wrpac-tool/pkg/clientspec"
	"github.com/sirosfoundation/siros-wrpac-tool/pkg/store"
)

const ageCheckTemplate = `entitlements:
  - https://uri.etsi.org/19475/Entitlement/Service_Provider
credentials:
  - doctype: eu.europa.ec.eudi.pid.1
    claims:
      - [eu.europa.ec.eudi.pid.1, age_over_18]
purpose:
  - lang: en
    value: Check that the customer is an adult
srv_description:
  - lang: en
    value: Age check
privacy_policy: https://r.test/privacy
`

const acmeMemberSpec = `name: Acme Shop
organization: Acme AB
identifier: LEISE-ACME00T8BM49AURSDO11
country: SE
support_uri: https://acme.test/support
csr: acme.csr
template: age-check
`

// newTemplateRepo lays out a registry repository: clients/ and templates/
// side by side, so apply finds the templates without --templates.
func newTemplateRepo(t *testing.T, template string) string {
	t.Helper()
	root := t.TempDir()
	clients := filepath.Join(root, "clients")
	for _, d := range []string{clients, filepath.Join(root, "templates")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeTemplateFile(t, root, template)
	writeCSR(t, clients, "acme")
	if err := os.WriteFile(filepath.Join(clients, "acme.yaml"), []byte(acmeMemberSpec), 0o644); err != nil {
		t.Fatal(err)
	}
	applyOpts.from = clients
	applyOpts.templates = ""
	applyOpts.out = filepath.Join(t.TempDir(), "issued")
	applyOpts.dryRun = false
	applyOpts.prune = false
	return root
}

func writeTemplateFile(t *testing.T, root, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(root, "templates", "age-check.yaml"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestApplyMintsTheTemplatePolicy(t *testing.T) {
	dep := newDeployment(t)
	newTemplateRepo(t, ageCheckTemplate)
	if err := runApply(nil, nil); err != nil {
		t.Fatalf("apply: %v", err)
	}

	claims := decodeWRPRCClaims(t)
	creds, ok := claims["credentials"].([]any)
	if !ok || len(creds) != 1 {
		t.Fatalf("credentials: %v", claims["credentials"])
	}
	c := creds[0].(map[string]any)
	if c["format"] != "mso_mdoc" || c["meta"].(map[string]any)["doctype_value"] != "eu.europa.ec.eudi.pid.1" {
		t.Errorf("credential query: %v", c)
	}
	path := c["claim"].([]any)[0].(map[string]any)["path"].([]any)
	if len(path) != 2 || path[0] != "eu.europa.ec.eudi.pid.1" || path[1] != "age_over_18" {
		t.Errorf("claim path: %v", path)
	}
	if claims["intended_use_id"] != "acme" {
		t.Errorf("WRPRC intended_use_id = %v, want the registered intended use", claims["intended_use_id"])
	}
	if claims["privacy_policy"] != "https://r.test/privacy" || claims["purpose"] == nil || claims["srv_description"] == nil {
		t.Errorf("descriptive claims missing: %v", claims)
	}

	// The registrar dataset beside the WRPRC, in the 472-2 shape.
	raw, err := os.ReadFile(filepath.Join(applyOpts.out, "acme", verifierInfoFile))
	if err != nil {
		t.Fatal(err)
	}
	var ds map[string]any
	if err := json.Unmarshal(raw, &ds); err != nil {
		t.Fatal(err)
	}
	id := ds["identifier"].([]any)[0].(map[string]any)
	if id["type"] != "http://data.europa.eu/eudi/id/LEI" || id["identifier"] != "LEISE-ACME00T8BM49AURSDO11" {
		t.Errorf("identifier: %v", id)
	}
	if ds["registryURI"] != "https://r.test/register.json" || ds["intendedUseIdentifier"] != "acme" || ds["policyURI"] != "https://r.test/privacy" {
		t.Errorf("dataset: %v", ds)
	}
	if p := ds["purpose"].([]any)[0].(map[string]any); p["content"] != "Check that the customer is an adult" {
		t.Errorf("purpose uses {lang, content}: %v", p)
	}

	s, err := store.Open(dep)
	if err != nil {
		t.Fatal(err)
	}
	e := s.ActiveByClient("acme")
	if e == nil || e.Template != "age-check" || e.TemplateFingerprint == "" {
		t.Fatalf("entry does not record the template: %+v", e)
	}
}

func TestApplyReissuesTheMembersOfAnEditedTemplate(t *testing.T) {
	dep := newDeployment(t)
	root := newTemplateRepo(t, ageCheckTemplate)
	if err := runApply(nil, nil); err != nil {
		t.Fatal(err)
	}
	s, _ := store.Open(dep)
	old := s.ActiveByClient("acme").Serial

	// Narrow nothing, widen to the portrait: the member must be re-issued
	// and the old certificate revoked, or it keeps the old grant.
	writeTemplateFile(t, root, strings.Replace(ageCheckTemplate,
		"age_over_18]", "age_over_18]\n      - [eu.europa.ec.eudi.pid.1, portrait]", 1))

	templates, err := clientspec.LoadTemplates(templatesDir())
	if err != nil {
		t.Fatal(err)
	}
	specs, err := clientspec.Load(applyOpts.from, templates)
	if err != nil {
		t.Fatal(err)
	}
	plan := buildPlan(s, specs)
	if len(plan) != 1 || plan[0].kind != "reissue" || plan[0].reason != "template age-check changed" {
		t.Fatalf("plan: %+v", plan)
	}

	if err := runApply(nil, nil); err != nil {
		t.Fatal(err)
	}
	s, _ = store.Open(dep)
	if !s.Register.Entries[old].Revoked {
		t.Error("the certificate minted from the old template is still valid")
	}
	if s.ActiveByClient("acme").Serial == old {
		t.Error("no new certificate was issued")
	}
}

func TestApplyTemplateIsIdempotent(t *testing.T) {
	dep := newDeployment(t)
	newTemplateRepo(t, ageCheckTemplate)
	if err := runApply(nil, nil); err != nil {
		t.Fatal(err)
	}
	s, _ := store.Open(dep)
	first := s.ActiveByClient("acme").Serial
	if err := runApply(nil, nil); err != nil {
		t.Fatal(err)
	}
	s, _ = store.Open(dep)
	if s.ActiveByClient("acme").Serial != first {
		t.Error("a second apply re-issued an unchanged member")
	}
}

func TestApplyWithoutCredentialsWritesNoDataset(t *testing.T) {
	newDeployment(t)
	newSpecRepo(t, pidSpec)
	if err := runApply(nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(applyOpts.out, "acme", verifierInfoFile)); err == nil {
		t.Error("a provider without credentials got a registrar dataset")
	}
	if _, ok := decodeWRPRCClaims(t)["credentials"]; ok {
		t.Error("a provider without credentials got a credentials claim")
	}
	if _, ok := decodeWRPRCClaims(t)["intended_use_id"]; ok {
		t.Error("a provider without credentials got an intended_use_id claim")
	}
}
