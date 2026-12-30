#!/bin/sh
# Generates a throwaway mTLS test PKI: a root CA, an issuing CA, a server
# leaf and one client leaf, all EC P-256. Output goes to the directory given
# as $1 (default: test/pki/out). Never install these in a system trust store.
#
#   ca-root.pem        root CA (trust anchor for tests)
#   ca-chain.pem       issuing CA followed by the root
#   server.pem/.key    serverAuth, URI identityd:server/main, DNS localhost and IP 127.0.0.1, ::1
#   client.pem/.key    clientAuth, URI SAN identityd:client/<name> (default: test)

set -eu

out="${1:-test/pki/out}"
client_name="${2:-test}"
days=30

mkdir -p "$out"
cd "$out"

ext="ext.cnf"
cat > "$ext" <<EOF
[root]
basicConstraints = critical, CA:TRUE, pathlen:1
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash

[issuing]
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid

[server]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost, IP:127.0.0.1, IP:::1, URI:identityd:server/main
authorityKeyIdentifier = keyid

[client]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = clientAuth
subjectAltName = URI:identityd:client/${client_name}
authorityKeyIdentifier = keyid
EOF

key() {
	openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1"
}

key ca-root.key
openssl req -new -x509 -key ca-root.key -subj "/CN=identityd test root (untrusted)" \
	-days "$days" -sha256 -extensions root -config "$ext" -out ca-root.pem

key ca-issuing.key
openssl req -new -key ca-issuing.key -subj "/CN=identityd test issuing CA (untrusted)" \
	-out ca-issuing.csr
openssl x509 -req -in ca-issuing.csr -CA ca-root.pem -CAkey ca-root.key -CAcreateserial \
	-days "$days" -sha256 -extfile "$ext" -extensions issuing -out ca-issuing.pem

leaf() {
	name="$1"
	subj="$2"
	key "$name.key"
	openssl req -new -key "$name.key" -subj "$subj" -out "$name.csr"
	openssl x509 -req -in "$name.csr" -CA ca-issuing.pem -CAkey ca-issuing.key \
		-CAcreateserial -days "$days" -sha256 -extfile "$ext" -extensions "$name" \
		-out "$name.pem"
}

leaf server "/CN=localhost"
leaf client "/CN=identityd client ${client_name}"

cat ca-issuing.pem ca-root.pem > ca-chain.pem
rm -f ./*.csr ./*.srl "$ext"

openssl verify -CAfile ca-root.pem -untrusted ca-issuing.pem server.pem client.pem
