package wrpac

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"net/url"
	"time"
)

// Request describes a WRPAC to be issued.
type Request struct {
	Kind  SubjectKind
	Level AssuranceLevel

	// CommonName is the WRP's trade name (EN 319 412-3 clause 4.2.1).
	CommonName string
	// Organization is the WRP's registered legal name. Required for LegalPerson.
	Organization string
	// GivenName and Surname apply to NaturalPerson subjects.
	GivenName string
	Surname   string
	// Country is the ISO 3166-1 alpha-2 code of establishment.
	Country string
	// Identifier is the EU-wide unique WRP identifier in the semantic form of
	// ETSI EN 319 412-1 clause 5.1.4, e.g. "LEIXG-529900T8BM49AURSDO55".
	Identifier string

	// SupportURI and Email populate subjectAltName. At least one is required:
	// go-trust rejects a WRPAC with no contact method.
	SupportURI string
	Email      string

	// DNSNames and ServiceURIs are the service's own subjectAltNames: the
	// names an OpenID4VP x509_san_dns or x509_san_uri client identifier must
	// match. They go beside the contact SANs above.
	DNSNames    []string
	ServiceURIs []string

	// ServiceIdentifier, when set, is the Subject attribute
	// OIDServiceIdentifier: the URI that binds this certificate to the WRPRC
	// issued for the same service (the WRPRC's service_identifier claim).
	ServiceIdentifier string

	Validity time.Duration

	// Key, when set, is certified instead of generating a fresh one. Used when
	// the subject's key lives on a token.
	Key crypto.Signer

	// PublicKey, when set, is certified without the CA ever holding the private
	// half. This is the CSR path: the subject keeps its key and the deployment
	// stores no secret for it. Takes precedence over Key.
	PublicKey crypto.PublicKey
}

// Issued is a freshly minted WRPAC, and the private key when the CA generated
// one. Key is nil on the CSR path — the subject holds it and the deployment
// never sees it.
type Issued struct {
	Certificate *x509.Certificate
	Key         crypto.Signer
}

// Issue mints a WRPAC signed by the CA.
func (c *CA) Issue(req Request) (*Issued, error) {
	if req.CommonName == "" {
		return nil, fmt.Errorf("wrpac: common name is required")
	}
	if req.Identifier == "" {
		return nil, fmt.Errorf("wrpac: identifier is required")
	}
	if req.SupportURI == "" && req.Email == "" {
		return nil, fmt.Errorf("wrpac: a support URI or email is required (subjectAltName must carry a contact)")
	}
	if req.Kind == LegalPerson && req.Organization == "" {
		return nil, fmt.Errorf("wrpac: organization is required for a legal person")
	}
	if req.Validity == 0 {
		req.Validity = 365 * 24 * time.Hour
	}

	policyOID, err := PolicyOIDFor(req.Kind, req.Level)
	if err != nil {
		return nil, err
	}
	oid, err := x509.ParseOID(policyOID)
	if err != nil {
		return nil, fmt.Errorf("wrpac: parse policy OID %q: %w", policyOID, err)
	}

	// Resolve what is being certified. Preference order matters: a caller that
	// supplied a public key explicitly does not want a key generated for it.
	var (
		key    crypto.Signer
		public crypto.PublicKey
	)
	switch {
	case req.PublicKey != nil:
		public = req.PublicKey
	case req.Key != nil:
		key = req.Key
		public = req.Key.Public()
	default:
		generated, genErr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if genErr != nil {
			return nil, fmt.Errorf("wrpac: generate key: %w", genErr)
		}
		key = generated
		public = generated.Public()
	}
	serial, err := serialNumber()
	if err != nil {
		return nil, err
	}

	// The two subject profiles are disjoint, and EN 319 412-3 LEG-4.2.1-1 says so
	// explicitly: for a legal person, clause 4.2.4 of EN 319 412-2 shall not
	// apply. So the identifier goes in a different attribute depending on which
	// profile is in force, and never in both.
	subject := pkix.Name{
		CommonName: req.CommonName,
		Country:    nonEmpty(req.Country),
	}
	switch req.Kind {
	case LegalPerson:
		// EN 319 412-3 LEG-4.2.1-2: countryName, organizationName,
		// organizationIdentifier and commonName.
		subject.Organization = nonEmpty(req.Organization)
		subject.ExtraNames = []pkix.AttributeTypeAndValue{
			{Type: oidOrganizationIdentifier, Value: req.Identifier},
		}
	case NaturalPerson:
		// EN 319 412-2 NAT-4.2.4-1: countryName, givenName and/or surname (or a
		// pseudonym), and commonName. NAT-4.2.4-2 puts the identifier in
		// serialNumber when those are not enough to make the subject unique —
		// which for a wallet-relying party they are not, since the EU-wide
		// identifier is the whole point. organizationIdentifier is a legal
		// person attribute and has no business on a natural person.
		subject.SerialNumber = req.Identifier
		if req.GivenName != "" {
			subject.ExtraNames = append(subject.ExtraNames,
				pkix.AttributeTypeAndValue{Type: asn1.ObjectIdentifier{2, 5, 4, 42}, Value: req.GivenName})
		}
		if req.Surname != "" {
			subject.ExtraNames = append(subject.ExtraNames,
				pkix.AttributeTypeAndValue{Type: asn1.ObjectIdentifier{2, 5, 4, 4}, Value: req.Surname})
		}
	}

	if req.ServiceIdentifier != "" {
		subject.ExtraNames = append(subject.ExtraNames,
			pkix.AttributeTypeAndValue{Type: OIDServiceIdentifier, Value: req.ServiceIdentifier})
	}

	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      subject,
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(req.Validity),
		// nonRepudiation is mandatory. It is deliberately not exclusive: the
		// same certificate may also carry digitalSignature, which is what lets
		// one WRPAC serve both request signing and metadata signing.
		KeyUsage:              x509.KeyUsageContentCommitment | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  false,
		Policies:              []x509.OID{oid},
		EmailAddresses:        nonEmpty(req.Email),
	}
	if req.SupportURI != "" {
		u, parseErr := url.Parse(req.SupportURI)
		if parseErr != nil {
			return nil, fmt.Errorf("wrpac: parse support URI: %w", parseErr)
		}
		tmpl.URIs = []*url.URL{u}
	}
	tmpl.DNSNames = append(tmpl.DNSNames, req.DNSNames...)
	for _, raw := range req.ServiceURIs {
		u, parseErr := url.Parse(raw)
		if parseErr != nil {
			return nil, fmt.Errorf("wrpac: parse service URI %q: %w", raw, parseErr)
		}
		tmpl.URIs = append(tmpl.URIs, u)
	}
	if c.CRLDistributionPoint != "" {
		tmpl.CRLDistributionPoints = []string{c.CRLDistributionPoint}
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.Certificate, public, c.Key)
	if err != nil {
		return nil, fmt.Errorf("wrpac: create certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("wrpac: parse issued certificate: %w", err)
	}
	if err := Validate(cert); err != nil {
		return nil, fmt.Errorf("wrpac: issued certificate fails its own profile check: %w", err)
	}
	return &Issued{Certificate: cert, Key: key}, nil
}
