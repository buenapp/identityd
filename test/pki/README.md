# Test PKI

`gen.sh` creates a throwaway mTLS hierarchy for tests and local rigs: a root CA, an issuing CA,
a server leaf (`localhost`, `127.0.0.1`, `::1`) and a client leaf with the URI SAN
`identityd:client/<name>`. Keys are EC P-256 and valid for 30 days.

```sh
sh test/pki/gen.sh                         # writes test/pki/out/, client name "test"
sh test/pki/gen.sh out/pki mailserver     # other directory, client name "mailserver"
```

Load `ca-root.pem` as the client trust anchor (with `X509_V_FLAG_PARTIAL_CHAIN` when pinning the
issuing CA instead). Generated files are not committed (`test/pki/out/` is ignored). Never install
them in a system trust store.

Production deployments issue these certificates from their own CA; identityd requires
`serverAuth` on its server leaf, `clientAuth` on client leaves, and exactly one
`identityd:client/<name>` URI SAN per client certificate.
