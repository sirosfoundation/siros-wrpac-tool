// Package jws produces compact ECDSA JSON Web Signatures (ES256, ES384 or
// ES512, following the signing key's curve).
//
// It exists so the ASN.1-to-raw signature conversion is written once. Go's
// crypto/ecdsa emits DER-encoded (r, s); JWS requires the two integers
// concatenated and left-padded to the curve size. Signing with the DER bytes
// produces a token every verifier rejects, and the failure looks like a key
// mismatch rather than an encoding bug.
package jws

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	_ "crypto/sha512" // SHA-384 and SHA-512 for ES384 and ES512
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"time"
)

// SignJAdES returns a compact JWS over raw payload bytes carrying the JAdES-B-B
// headers of ETSI TS 119 182-1: the signing time in iat and the SHA-256
// thumbprint of the signing certificate in x5t#S256.
//
// It exists so a LoTE can be signed by a key on a PKCS#11 token. g119612 ships
// its own PKCS#11 signer, but that one drives the crypto11 stack while this tool
// uses go-cryptoutil's — and two stacks calling C_Initialize on the same module
// in one process is precisely the conflict this package's callers already hit.
func SignJAdES(payload []byte, key crypto.Signer, chain []*x509.Certificate) (string, error) {
	if len(chain) == 0 {
		return "", fmt.Errorf("jws: JAdES requires a signing certificate")
	}
	thumb := sha256.Sum256(chain[0].Raw)
	header := map[string]any{
		"iat":      time.Now().UTC().Unix(),
		"x5t#S256": base64.RawURLEncoding.EncodeToString(thumb[:]),
		"x5c":      encodeChain(chain),
	}
	return signWithHeader(header, payload, key)
}

// Sign returns a compact JWS over payload, with typ in the protected header and
// the certificate chain (leaf first) in x5c when one is supplied.
func Sign(typ string, payload any, key crypto.Signer, chain []*x509.Certificate) (string, error) {
	header := map[string]any{"typ": typ}
	if len(chain) > 0 {
		header["x5c"] = encodeChain(chain)
	}

	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("jws: marshal payload: %w", err)
	}
	return signWithHeader(header, payloadJSON, key)
}

// signWithHeader sets alg from the key, serialises the protected header and
// signs the payload bytes.
func signWithHeader(header map[string]any, payload []byte, key crypto.Signer) (string, error) {
	alg, hash, err := algorithm(key)
	if err != nil {
		return "", err
	}
	header["alg"] = alg
	headerJSON, err := json.Marshal(header)
	if err != nil {
		return "", fmt.Errorf("jws: marshal header: %w", err)
	}

	enc := base64.RawURLEncoding
	signingInput := enc.EncodeToString(headerJSON) + "." + enc.EncodeToString(payload)

	h := hash.New()
	h.Write([]byte(signingInput))
	sig, err := signECDSA(key, h.Sum(nil), hash)
	if err != nil {
		return "", err
	}
	return signingInput + "." + enc.EncodeToString(sig), nil
}

func encodeChain(chain []*x509.Certificate) []string {
	x5c := make([]string, len(chain))
	for i, c := range chain {
		x5c[i] = base64.StdEncoding.EncodeToString(c.Raw)
	}
	return x5c
}

// algorithm returns the JWS alg and hash for an ECDSA key's curve (RFC 7518,
// Section 3.4).
func algorithm(key crypto.Signer) (string, crypto.Hash, error) {
	pub, ok := key.Public().(*ecdsa.PublicKey)
	if !ok {
		return "", 0, fmt.Errorf("jws: an ECDSA key is required, got %T", key.Public())
	}
	switch pub.Curve {
	case elliptic.P256():
		return "ES256", crypto.SHA256, nil
	case elliptic.P384():
		return "ES384", crypto.SHA384, nil
	case elliptic.P521():
		return "ES512", crypto.SHA512, nil
	default:
		return "", 0, fmt.Errorf("jws: unsupported curve %s", pub.Curve.Params().Name)
	}
}

// signECDSA signs a digest and re-encodes the DER signature as raw r||s,
// each left-padded to the curve size.
func signECDSA(key crypto.Signer, digest []byte, hash crypto.Hash) ([]byte, error) {
	der, err := key.Sign(rand.Reader, digest, hash)
	if err != nil {
		return nil, fmt.Errorf("jws: sign: %w", err)
	}
	var parsed struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(der, &parsed); err != nil {
		return nil, fmt.Errorf("jws: decode signature: %w", err)
	}
	pub, ok := key.Public().(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("jws: an ECDSA key is required, got %T", key.Public())
	}
	size := (pub.Curve.Params().BitSize + 7) / 8
	out := make([]byte, 2*size)
	parsed.R.FillBytes(out[:size])
	parsed.S.FillBytes(out[size:])
	return out, nil
}
