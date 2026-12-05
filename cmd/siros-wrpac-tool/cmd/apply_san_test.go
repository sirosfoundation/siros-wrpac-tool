package cmd

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sirosfoundation/siros-wrpac-tool/pkg/clientspec"
	"github.com/sirosfoundation/siros-wrpac-tool/pkg/store"
	"github.com/sirosfoundation/siros-wrpac-tool/pkg/wrpac"
)

const sanMemberSpec = `name: School Verifier
organization: Umbrella AB
identifier: LEISE-UMBRELLA0000000001
country: SE
support_uri: https://umbrella.example.org/support
csr: acme.csr
sans:
  dns: [b.schools.example]
`

func readIssuedWRPAC(t *testing.T) *x509.Certificate {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(applyOpts.out, "acme", "wrpac.pem"))
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(raw)
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestApplySelectsByDefaultAndBindsTheService(t *testing.T) {
	dep := newDeployment(t)
	root := newTemplateRepo(t, strings.Replace(ageCheckTemplate, "entitlements:", "match: [\"*\"]\nentitlements:", 1))
	if err := os.WriteFile(filepath.Join(root, "clients", "acme.yaml"), []byte(sanMemberSpec), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := runApply(nil, nil); err != nil {
		t.Fatalf("apply: %v", err)
	}

	cert := readIssuedWRPAC(t)
	if len(cert.DNSNames) != 1 || cert.DNSNames[0] != "b.schools.example" {
		t.Errorf("DNS SANs: %v", cert.DNSNames)
	}
	var svc string
	for _, n := range cert.Subject.Names {
		if n.Type.Equal(wrpac.OIDServiceIdentifier) {
			svc, _ = n.Value.(string)
		}
	}
	if svc != "dns:b.schools.example" {
		t.Errorf("WRPAC service identifier: %q", svc)
	}
	if err := wrpac.Validate(cert); err != nil {
		t.Errorf("the WRPAC fails its own profile: %v", err)
	}
	claims := decodeWRPRCClaims(t)
	if claims["service_identifier"] != "dns:b.schools.example" {
		t.Errorf("WRPRC service_identifier: %v", claims["service_identifier"])
	}
	if claims["credentials"] == nil {
		t.Error("the default template's policy was not minted")
	}

	// A more specific template appears: the plan names the move.
	writeFile(t, filepath.Join(root, "templates", "schools.yaml"),
		strings.Replace(ageCheckTemplate, "entitlements:", "match: [\"dns:*.schools.example\"]\nentitlements:", 1))
	s, _ := store.Open(dep)
	ts, err := clientspec.LoadTemplates(templatesDir())
	if err != nil {
		t.Fatal(err)
	}
	specs, err := clientspec.Load(applyOpts.from, ts)
	if err != nil {
		t.Fatal(err)
	}
	plan := buildPlan(s, specs)
	if len(plan) != 1 || plan[0].kind != "reissue" || plan[0].reason != `template "age-check" -> "schools"` {
		t.Fatalf("plan: %+v", plan)
	}
}

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}
