package cmd

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/sirosfoundation/siros-wrpac-tool/pkg/clientspec"
	"github.com/sirosfoundation/siros-wrpac-tool/pkg/wrprc"
)

// verifierInfoFile is the registrar dataset delivered beside the WRPRC.
const verifierInfoFile = "verifier_info.json"

// credentialQueries renders credential grants as TS 119 475 Table 9 queries.
func credentialQueries(grants []clientspec.CredentialGrant) []wrprc.Credential {
	var out []wrprc.Credential
	for _, g := range grants {
		c := wrprc.Credential{Format: g.Format()}
		if g.DocType != "" {
			c.Meta = map[string]any{"doctype_value": g.DocType}
		} else {
			c.Meta = map[string]any{"vct_values": []string{g.VCT}}
		}
		for _, path := range g.Claims {
			c.Claim = append(c.Claim, wrprc.Claim{Path: append([]string(nil), path...)})
		}
		out = append(out, c)
	}
	return out
}

// langStrings converts spec localised texts to the WRPRC shape.
func langStrings(in []clientspec.LangString) []wrprc.MultiLangString {
	var out []wrprc.MultiLangString
	for _, l := range in {
		out = append(out, wrprc.MultiLangString{Lang: l.Lang, Value: l.Value})
	}
	return out
}

// datasetLangStrings converts localised texts to the {lang, content} shape of
// the ETSI TS 119 472-2 registrar dataset.
func datasetLangStrings(in []clientspec.LangString) []map[string]string {
	out := make([]map[string]string, 0, len(in))
	for _, l := range in {
		out = append(out, map[string]string{"lang": l.Lang, "content": l.Value})
	}
	return out
}

// registrarDataset builds the `data` of the ETSI TS 119 472-2 §6.3.2.2
// registrar_dataset verifier_info element (RO-06..11): the registered
// identifier, the service description, the registry, the intended use, the
// purpose and the privacy policy. A verifier serves it as is beside the WRPRC.
func registrarDataset(baseURL string, spec *clientspec.Spec) (map[string]any, error) {
	idType, ok := spec.IdentifierType()
	if !ok {
		return nil, fmt.Errorf("apply: %s: identifier %q has no TS 119 475 identifier type", spec.ID, spec.Identifier)
	}
	return map[string]any{
		"identifier":            []map[string]string{{"type": idType, "identifier": spec.Identifier}},
		"srvDescription":        datasetLangStrings(spec.SrvDescription),
		"registryURI":           baseURL + "/" + registerFile,
		"intendedUseIdentifier": intendedUseID(spec),
		"purpose":               datasetLangStrings(spec.Purpose),
		"policyURI":             spec.PrivacyPolicy,
	}, nil
}

// intendedUseID is the register's identifier of a client's intended use: the
// client id, since in this registrar a client has exactly one. Only a party
// that requests credentials has an intended use. The WRPRC (TS 119 475
// intended_use_id) and the registrar dataset (intendedUseIdentifier) both
// take it from here, so the two cannot drift apart.
func intendedUseID(spec *clientspec.Spec) string {
	if len(spec.Credentials) == 0 {
		return ""
	}
	return spec.ID
}

func writeRegistrarDataset(path, baseURL string, spec *clientspec.Spec) error {
	data, err := registrarDataset(baseURL, spec)
	if err != nil {
		return err
	}
	raw, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return fmt.Errorf("apply: %s: registrar dataset: %w", spec.ID, err)
	}
	if err := os.WriteFile(path, append(raw, '\n'), 0o644); err != nil {
		return fmt.Errorf("apply: write registrar dataset: %w", err)
	}
	return nil
}
