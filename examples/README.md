# Example client repository

The layout `siros-wrpac-tool apply --from` expects. Keep it in git.

```
clients/
  example-pid-provider.yaml    a registration
  example-pid-provider.csr     the client's certificate signing request
  example-shop.yaml            a verifier registered from a template
  example-shop.csr
templates/
  age-check.yaml               the policy shared by a category of verifiers
```

`apply` reads templates from `templates/` beside `--from`, or from
`--templates`. A spec that names a template takes its entitlements, what may
be requested and why; see [`templates/age-check.yaml`](templates/age-check.yaml).

A client generates its own key and CSR, and sends only the CSR:

```sh
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout private.key -out example-pid-provider.csr \
  -subj "/CN=Example PID Provider"
```

`private.key` never leaves the client. Commit the `.csr` and the `.yaml`.

Then, from the deployment operator's side:

```sh
siros-wrpac-tool apply -d ./deployment --from ./clients --dry-run
siros-wrpac-tool apply -d ./deployment --from ./clients
```

Issued material lands in `clients/<id>.issued/` as `wrpac.pem` and `wrprc.jwt`,
plus `verifier_info.json` for a party that requests credentials: the ETSI
TS 119 472-2 registrar dataset a verifier sends beside its WRPRC.
Both are public, so they can be committed back alongside the request that
produced them.
