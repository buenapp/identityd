# Design: blocking client mutual TLS

## Decisions

- `Client.connect` keeps the Unix-socket API and behavior. `Client.connectTls` adds a blocking,
  one-request-at-a-time TCP client with the same request methods.
- A TLS connection requires a nonempty host, nonzero port, client certificate chain, client
  private key, server CA bundle and expected server URI SAN. Missing values fail before a socket
  is created. An optional CRL file enables revocation checking. Certificate, key, CA and CRL files
  are loaded and validated before any TCP connection attempt. Private keys must not be encrypted;
  the client never prompts for a passphrase or reads standard input while loading them.
- Both peers use private mTLS. The client loads only the configured server CA bundle, sets
  `PARTIAL_CHAIN`, and never loads the system trust store. The bundle may contain an issuing CA
  without its root.
- TLS 1.3 is the only protocol. Cipher suites and groups match the server:
  `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`, `TLS_AES_128_GCM_SHA256`, and
  `X25519:P-256`. Tickets, resumption, renegotiation and client kTLS are disabled.
- The server certificate must contain an Extended Key Usage extension with `serverAuth` and
  exactly one URI SAN, byte-for-byte equal to the configured server URI. DNS names and IP
  addresses do not authenticate this connection.
- The TCP socket is non-blocking internally. A born event port and one one-shot deadline timer
  drive connect, handshake, writes and reads. The public client remains blocking and serializes
  all requests on one connection.
- Every user of the exported `client` module links OpenSSL, including Unix-only clients.
- On platforms with `SO_NOSIGPIPE`, the TCP descriptor sets it before the TLS handshake so an
  OpenSSL write to a closed peer returns `EPIPE` instead of raising `SIGPIPE`. The process signal
  disposition is unchanged. TLS connect returns `NoSigpipe` on platforms without the option; the
  Unix path remains available because it uses `MSG_NOSIGNAL`.

## Checks and errors

`Client.connectTls` completes the handshake and server authorization before returning. No
protocol frame is written before both succeed. A TLS 1.3 server can send its `Finished` before
the client-certificate refusal alert arrives, so `ClientCertificateRefused` may be returned by
the first request write or read instead of by `connectTls`.

| Error | Meaning |
|---|---|
| `CannotConnect` | Address resolution or TCP connect failed. |
| `ServerNotTrusted` | The server chain, validity, purpose or configured CRL check failed. |
| `WrongServerIdentity` | The server URI SAN is absent, duplicated or different. |
| `ClientCertificateRefused` | The server's TLS layer refused the client certificate: unknown CA, expired, revoked or wrong purpose. |
| `InvalidClientCertificate` | The client certificate chain could not be loaded. |
| `ClientCertificateNotFound` | The client certificate file does not exist. |
| `ClientCertificatePermissionDenied` | The client certificate file cannot be read. |
| `ClientCertificateIsDirectory` | The client certificate path is a directory. |
| `InvalidClientKey` | The client private key could not be loaded. |
| `ClientKeyNotFound` | The client private key file does not exist. |
| `ClientKeyPermissionDenied` | The client private key file cannot be read. |
| `ClientKeyIsDirectory` | The client private key path is a directory. |
| `EncryptedClientKey` | The client private key is encrypted; an unencrypted key is required. |
| `ClientCertificateKeyMismatch` | The client private key does not match the client certificate. |
| `InvalidServerCa` | The server CA bundle could not be loaded. |
| `ServerCaNotFound` | The server CA file does not exist. |
| `ServerCaPermissionDenied` | The server CA file cannot be read. |
| `ServerCaIsDirectory` | The server CA path is a directory. |
| `InvalidCrlFile` | The CRL bundle could not be loaded or validated. |
| `CrlFileNotFound` | The CRL file does not exist. |
| `CrlFilePermissionDenied` | The CRL file cannot be read. |
| `CrlFileIsDirectory` | The CRL path is a directory. |
| `TimeLimitExceeded` | A connect, handshake, write or reply deadline expired. |
| `ConnectionLost` | The peer closed, reset or broke the established connection. |
| `ConnectionUnusable` | A prior transport or framing failure permanently closed the exchange path. |
| `HandshakeFailed` | TLS negotiation failed without a more specific classification. |
| `NoSigpipe` | The platform cannot protect a TLS descriptor from `SIGPIPE`. |

Configuration errors name the missing setting: `MissingHost`, `MissingPort`,
`MissingClientCertificate`, `MissingClientKey`, `MissingServerCa` or `MissingServerUri`.
Diagnostics never include private-key bytes. File-access errors preserve the failing path and
report `no such file`, `permission denied` or `is a directory` from the failed load.

A client certificate with a valid chain whose URI SAN is not configured on the server is refused
after the handshake without a TLS alert, so the client reports `ConnectionLost` on its first
request. `ClientCertificateRefused` is reserved for a refusal by the server's TLS layer.

After any timeout, transport I/O error, malformed or oversized received frame, or wrong request
id, the connection is permanently unusable. Later calls return `ConnectionUnusable` before
reading or writing, and `close` remains safe and idempotent. On a usable TLS connection whose
handshake completed, `close` attempts one non-blocking `close_notify` without waiting for the
peer's reply or retrying on `WANT_WRITE`; after a failure, timeout or framing error it closes
without `SSL_shutdown`. The Unix path applies the same rule
to transport and framing failures so a desynchronized stream is never reused; successful Unix
behavior is unchanged. An oversized outgoing payload is rejected before any bytes are written
and does not poison the connection.

## Limits

| Setting | Default | Scope |
|---|---:|---|
| `connect_timeout_ms` | 5000 | One deadline across TCP connect attempts after name resolution. |
| `handshake_timeout_ms` | 5000 | One deadline for the complete TLS handshake. |
| `reply_timeout_ms` | 30000 | One write deadline and one complete-reply read deadline. |

Zero timeouts are refused. The timer uses the monotonic clock and is not restarted by partial
TLS reads or writes. Name resolution uses the operating system resolver before the TCP connect
deadline is applied to the selected addresses.

## Rejected alternatives

- Hostname verification was rejected because the fixed identity is a URI SAN and the same
  identity rules must apply to both peers.
- A system-CA fallback and DANE were rejected for this private mTLS connection.
- Blocking socket calls without deadlines were rejected because a stalled peer could block
  `idctl` forever.
- Per-request timers that restart after each partial read were rejected because a trickling peer
  could extend a reply forever.
