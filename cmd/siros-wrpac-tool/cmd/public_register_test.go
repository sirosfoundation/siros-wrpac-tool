package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type publicRegisterFile struct {
	WRPs []map[string]any `json:"wallet_relying_parties"`
}

func readPublicRegister(t *testing.T, dep string) []map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dep, "public", "register.json"))
	if err != nil {
		t.Fatal(err)
	}
	var f publicRegisterFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	return f.WRPs
}

// The site builds /clients/<client_id>/ from the public register alone, so the
// register must name each party's client id, mark the certificate a
// re-issuance replaced, and say why and when it was revoked.
func TestPublicRegisterNamesClientsAndSupersededEntries(t *testing.T) {
	dep := newDeployment(t)
	dir := newSpecRepo(t, pidSpec)
	if err := runApply(nil, nil); err != nil {
		t.Fatal(err)
	}
	narrowed := pidSpec[:len(pidSpec)-len("provides:\n  - vct: urn:eudi:pid:1\n")]
	if err := os.WriteFile(filepath.Join(dir, "acme.yaml"), []byte(narrowed), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := runApply(nil, nil); err != nil {
		t.Fatal(err)
	}

	wrps := readPublicRegister(t, dep)
	if len(wrps) != 2 {
		t.Fatalf("public register has %d entries, want 2", len(wrps))
	}
	// Both issuances can fall in the same second, so find each by its flag.
	old, cur := wrps[0], wrps[1]
	if cur["superseded"] == true {
		old, cur = cur, old
	}
	for _, e := range wrps {
		if e["client_id"] != "acme" {
			t.Errorf("entry %v: client_id = %v, want acme", e["serial"], e["client_id"])
		}
	}
	if old["superseded"] != true || old["revoked"] != true {
		t.Errorf("first entry: superseded=%v revoked=%v, want both true", old["superseded"], old["revoked"])
	}
	if old["revocation_reason"] != float64(4) {
		t.Errorf("revocation_reason = %v, want 4 (superseded)", old["revocation_reason"])
	}
	if s, _ := old["revoked_at"].(string); s == "" {
		t.Error("revoked entry has no revoked_at")
	}
	if cur["superseded"] != false || cur["revoked"] != false {
		t.Errorf("current entry: superseded=%v revoked=%v, want both false", cur["superseded"], cur["revoked"])
	}
	for _, k := range []string{"revoked_at", "revocation_reason"} {
		if _, ok := cur[k]; ok {
			t.Errorf("current entry carries %s", k)
		}
	}
}

// Re-publishing an unchanged register must write the same file, so the state
// repository does not record a change on every scheduled publish.
func TestPublicRegisterIsStable(t *testing.T) {
	dep := newDeployment(t)
	dir := newSpecRepo(t, pidSpec)
	writeCSR(t, dir, "beta")
	beta := []byte(`name: Beta Verifier
organization: Beta AB
identifier: LEIXG-BETA00T8BM49AURSDO11
country: SE
support_uri: https://beta.test/support
csr: beta.csr
entitlements:
  - https://uri.etsi.org/19475/Entitlement/Service_Provider
`)
	if err := os.WriteFile(filepath.Join(dir, "beta.yaml"), beta, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := runApply(nil, nil); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dep, "public", "register.json")
	first, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		if err := publishCmd.RunE(nil, nil); err != nil {
			t.Fatal(err)
		}
		again, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if string(again) != string(first) {
			t.Fatalf("publish %d wrote a different register:\n%s\nvs\n%s", i, again, first)
		}
	}
}
