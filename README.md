# siros-wrpac-tool

[![CI](https://github.com/sirosfoundation/siros-wrpac-tool/actions/workflows/ci.yml/badge.svg)](https://github.com/sirosfoundation/siros-wrpac-tool/actions/workflows/ci.yml)
[![Security](https://github.com/sirosfoundation/siros-wrpac-tool/actions/workflows/security.yml/badge.svg)](https://github.com/sirosfoundation/siros-wrpac-tool/actions/workflows/security.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/sirosfoundation/siros-wrpac-tool/badge)](https://scorecard.dev/viewer/?uri=github.com/sirosfoundation/siros-wrpac-tool)
[![Go Version](https://img.shields.io/github/go-mod/go-version/sirosfoundation/siros-wrpac-tool)](https://go.dev/)
[![GHCR](https://img.shields.io/badge/ghcr.io-sirosfoundation%2Fsiros--wrpac--tool-blue)](https://ghcr.io/sirosfoundation/siros-wrpac-tool)
[![License](https://img.shields.io/badge/License-BSD_2--Clause-blue.svg)](LICENSE)

An Access CA and Registrar for EUDI wallet-relying party certificates:

- **WRPAC** — an X.509 access certificate on the ETSI TS 119 411-8 profile
- **WRPRC** — a registration certificate as `rc-wrp+jwt`, ETSI TS 119 475 **V1.2.1**

Both apply to **issuers as well as verifiers**: under CIR (EU) 2025/848 a PID or
attestation provider is a registered wallet-relying party in its own right, and
per ETSI TS 119 472-3 an issuer's WRPAC signs its OpenID4VCI Issuer Metadata.

> Development and test tooling. Not a supervised trust service — certificates it
> mints have no standing outside a test ecosystem.

## Quick start

```sh
make build

# once: creates the Access CA and the registration certificate provider
./bin/siros-wrpac-tool init -d ./deployment --base-url https://registrar.example.org

# register a party from a spec + CSR, and mint both its certificates
./bin/siros-wrpac-tool apply -d ./deployment --from ./clients --dry-run
./bin/siros-wrpac-tool apply -d ./deployment --from ./clients

./bin/siros-wrpac-tool lote   -d ./deployment      # publish trust anchors (TS 119 602)
./bin/siros-wrpac-tool tsl    -d ./deployment      # the same, as a TS 119 612 XML list
./bin/siros-wrpac-tool revoke -d ./deployment <serial>
./bin/siros-wrpac-tool serve  -d ./deployment --addr :8080
```

`sandbox` emits a throwaway set in one command when you want fixtures rather
than a running registrar. `entitlements` lists the accepted `--entitlement` URIs.

## How it is meant to be run

**A git repository of per-client YAML is the source of truth**; the deployment's
register is derived from it. `apply` reconciles the two. A future management UI
only ever writes YAML and commits — it never touches the store. See
[`examples/`](examples/) for a commented spec.

**Templates carry the policy for a category of verifiers.** A file in
`templates/` lists what members may request (credentials and claim paths), why,
and the entitlements; a client spec takes it with `template: <name>` and may
not set those fields itself. Each member gets its own WRPRC minted from the
template, since the WRPRC's `sub` must be the member's own identifier. Editing a
template re-issues all its members and revokes their previous certificates.
Members that request credentials also get `verifier_info.json`, the ETSI
TS 119 472-2 registrar dataset to send beside the WRPRC.

**Verifiers are services, identified by their SANs.** A spec lists `sans`
(`dns`, `uri`), which go into the WRPAC beside the contact SANs. A template's
`match` list (exact names, `dns:*.<domain>`, `uri:<prefix>/*`, or `*`) selects it
for specs with SANs and no policy of their own: an exact match beats a wildcard,
a longer pattern beats a shorter one, and a `*` template is the default for every
verifier nothing else covers. Each spec also gets a `service_identifier`
(default: its first URI SAN, else `dns:` and its first DNS SAN) in both the
WRPAC (Subject attribute 0.4.0.19475.99.1) and the WRPRC, so services sharing
an organisation identifier cannot present each other's WRPRC.

**Clients keep their own keys.** Each spec names a CSR; the deployment certifies
the public key and never holds the private half, so neither the repository nor
the deployment stores a client secret. The CSR's self-signature is checked on
load — that is the proof of possession.

**Deleting a spec does not revoke** without `--prune`. Revocation is close to
irreversible; `revoked: true` is the reversible way to take a client out.

**The deployment directory must persist.** It holds the CA key, the CRL number
(RFC 5280 requires it to increase) and status list indices (reusing a slot would
transfer a previous holder's revocation to a new certificate). `init` refuses to
run twice for the same reason.

## Revocation

`revoke` drives both mechanisms together — the WRPAC serial onto the CRL *and*
the WRPRC's status list bit. Revoking one alone leaves the party usable through
the other. The CRL is published even when empty: "nothing is revoked" is a
different statement from "no CRL available".

**Republish at least as often as the validities you chose.** `init` records
`--crl-validity` and `--status-list-validity` (default one week each) in the
register, and every `publish` — including the one after `issue`, `revoke` and
`apply` — signs with them. The status list also carries a one-hour `ttl` cache
hint that is independent of its `exp`: consumers refetch hourly and pick up a
republished list, while `exp` bounds how long an old one may live. A deployment
that publishes on a schedule rather than as a daemon should run `publish` well
inside the shorter of the two.

## Keys on a PKCS#11 token

```sh
export SIROS_WRPAC_PKCS11_PIN=...
./bin/siros-wrpac-tool init -d ./deployment --base-url https://registrar.example.org \
  --pkcs11-module /usr/lib/softhsm/libsofthsm2.so --pkcs11-token siros \
  --ca-key-label wrpac-ca --registrar-key-label wrpac-registrar
```

The keys must already exist on the token — this tool certifies keys, it does not
create them. With `--pkcs11-module` no private key is written to disk. **The PIN
is never persisted**: the register records only the name of the environment
variable to read it from.

## Installing a release

Tagged releases carry Linux amd64 and arm64 binaries, `SHA256SUMS`, and a SLSA
build provenance attestation. They are cgo-enabled and dynamically linked
against glibc (2.35 or newer), because that is what a vendor PKCS#11 module such
as YubiHSM's needs; the container image below is static and cannot load one.

```sh
gh release download v0.2.0 -R sirosfoundation/siros-wrpac-tool
sha256sum -c SHA256SUMS
gh attestation verify siros-wrpac-tool-linux-amd64 -R sirosfoundation/siros-wrpac-tool
install -m 0755 siros-wrpac-tool-linux-amd64 /usr/local/bin/siros-wrpac-tool
```

Pin the version wherever the tool runs unattended.

## Docker

```sh
docker compose up      # serves a registrar on :8080 from ./deployment
```

Statically linked but with cgo, because PKCS#11 needs it. SoftHSM is installed so
a deployment can be exercised without real hardware; mount a vendor module for a
production token.

## Conformance notes

Certificates are validated against their profile before they are returned, so a
non-conformant one is a mint-time error rather than something a wallet discovers
later. Two rules that are easy to get wrong:

- **EN 319 412-2 and EN 319 412-3 are disjoint.** `LEG-4.2.1-1` disapplies the
  natural-person clause for legal persons, so the identifier goes in
  `organizationIdentifier` (2.5.4.97) for a legal person and `serialNumber`
  (2.5.4.5) for a natural person — never both. Requires go-trust **v0.20.0+**,
  which reads 2.5.4.97.
- **`ServiceStatus` is forbidden in a LoTE and required in a TSL.** Outside the
  PuB-EAA profile, presence in a LoTE *is* the trust statement; every TS 119 612
  service carries an explicit status URI instead. The two commands publish the
  same anchors and must not be made to agree here.
- **A TSL needs its default namespace bound.** Child elements are unprefixed, so
  without `xmlns` on the root they land in no namespace and a consumer looking in
  the 02231 namespace finds an empty list — a document that round-trips through
  its own parser and is unreadable by anything else.

Output is built from g119612's own types. The LoTE is written in `publish-lote`'s
layout, so it drops into a `tsl-tool` pipeline directory unchanged; the TSL is a
single file, because its XMLDSig signature is enveloped rather than detached.

`go.mod` carries a `replace` for `moov-io/signedxml` that g119612 needs. Go
ignores `replace` in dependencies, so importing `pkg/lote` or `pkg/tsl` elsewhere
needs the same line. Most consumers should not import either — prefer go-trust's
AuthZEN API over hand-written trust evaluation.

TSL signatures are produced here rather than by signedxml's own signer, whose
algorithm table has ECDSA disabled; its exclusive canonicalization *is* used,
since that is the part that must agree byte for byte with every verifier.

## Known limits

- `serve` is plain HTTP by design — terminate TLS in front of it.
- Keys issued *to* relying parties are software keys; they belong to the party.
- **Relying Party Services are not modelled.** ARF v3.0.0 and TS5 give a party a
  `services` array with a `serviceIdentifier` and bind WRPRC to WRPAC by both.
  One service per party is permitted when there is no intermediary, which is what
  this models — and ETSI TS 119 475 V1.2.1 has no service identifier field yet,
  so there is nowhere standards-defined to put one.

## Contributing

`main` is protected; changes go through a pull request. See
[CONTRIBUTING.md](CONTRIBUTING.md).

## License

BSD 2-Clause. See [LICENSE](LICENSE).
