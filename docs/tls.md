# TLS and post-quantum key exchange

Hedgerow can use TLS on all three hops: application → proxy, proxy → PostgreSQL and
proxy → MongoDB. It leaves Go's key-exchange settings at their defaults, so hybrid
post-quantum **X25519MLKEM768** (ML-KEM-768 combined with X25519) is negotiated with any
peer that supports it. If the peer doesn't, the connection falls back to a classical group.
Optionally, the proxy can refuse clients that can't do post-quantum key exchange.

Hybrid key exchange protects today's traffic against "harvest now, decrypt later": a
recording made now stays safe even if large quantum computers later break X25519, as long
as ML-KEM holds (and vice versa). Certificates and signatures are still classical
(ECDSA/RSA); only the key exchange is post-quantum.

## Configuration

```yaml
tls:                                  # client-facing, both listeners
  cert_file: /etc/hedgerow/tls/server.pem   # PEM certificate chain
  key_file: /etc/hedgerow/tls/server.key    # PEM private key
  require_post_quantum: false         # true: only hybrid ML-KEM groups, TLS 1.3 only

postgres:
  upstream: db.internal:5432
  upstream_tls:                       # present = TLS with full verification
    ca_file: /etc/hedgerow/tls/db-ca.pem    # omit to use the system roots
    server_name: db.internal          # default: the host part of upstream
  ...

mongo:
  upstream: mongo.internal:27017
  upstream_tls:
    ca_file: /etc/hedgerow/tls/mongo-ca.pem
  ...
```

- **Client TLS is required once configured.** A PostgreSQL client that doesn't ask for TLS
  gets `FATAL 28000: hedgerow: TLS is required`. A MongoDB client that doesn't start with a
  TLS handshake is disconnected. The exception is PostgreSQL cancel requests, which are
  accepted in plaintext: they carry only a process id and a random key, and libpq before
  version 17 always sends them unencrypted.
- **PostgreSQL clients** may use `sslmode=require`, `verify-ca` or `verify-full` (use
  `verify-full`). PostgreSQL 17's `sslnegotiation=direct` is supported, with ALPN
  `postgresql`. Bytes sent between SSLRequest and the handshake are refused
  (CVE-2021-23214).
- **MongoDB clients** use `tls=true` (with `tlsCAFile=` for a private CA).
- **Upstream verification** always checks the certificate chain and the host name. There is
  no option to skip it. The proxy also forwards PostgreSQL cancel requests over TLS when
  `upstream_tls` is set.
- **`require_post_quantum: true`** sets the allowed groups to X25519MLKEM768,
  SecP256r1MLKEM768 and SecP384r1MLKEM1024, and the minimum version to TLS 1.3. Clients
  that offer only classical groups, or only TLS 1.2, fail the handshake.

## What gets logged

The proxy logs one line per connection and hop, with the TLS version, the key-exchange
group and whether it is post-quantum. It never logs key material:

```json
{"level":"INFO","msg":"client tls","proto":"postgres","tls_version":"TLS 1.3","tls_group":"X25519MLKEM768","post_quantum":true,"direct":false}
{"level":"INFO","msg":"upstream tls","proto":"postgres","tls_version":"TLS 1.3","tls_group":"X25519MLKEM768","post_quantum":true}
```

At startup with the `aws-kms` key provider, it logs how it reached KMS:

```json
{"level":"INFO","msg":"aws kms: hybrid post-quantum TLS negotiated","tls_version":"TLS 1.3","tls_group":"X25519MLKEM768","post_quantum":true}
```

A classical group is logged as a warning. A custom plain-HTTP endpoint (LocalStack) logs
"did not use TLS".

## Measured compatibility

Measured on 2026-12-13 with Hedgerow built with Go 1.27.5. The client rows come from
`TestPGClientTLS`, `TestMongoClientTLS` and `TestPGRequirePostQuantum`, the server rows from
`TestPGUpstreamTLS` and `TestMongoUpstreamTLS`, and the AWS rows from a TLS handshake with
the public endpoints.

| Hop | Peer | TLS stack | Negotiated |
| --- | --- | --- | --- |
| client → proxy | pgx (Go) | Go crypto/tls | TLS 1.3, **X25519MLKEM768** |
| client → proxy | psql 17 (SSLRequest and `sslnegotiation=direct`) | OpenSSL 4 (Homebrew) | TLS 1.3, **X25519MLKEM768** |
| client → proxy | psycopg 3 (binary wheel, libpq 18) | bundled OpenSSL | TLS 1.3, **X25519MLKEM768** |
| client → proxy | node-postgres (Node 26) | OpenSSL 4.1 | TLS 1.3, **X25519MLKEM768** |
| client → proxy | MongoDB Go driver v2 | Go crypto/tls | TLS 1.3, **X25519MLKEM768** |
| client → proxy | pymongo (Python 3, `ssl`) | OpenSSL 3.6 | TLS 1.3, **X25519MLKEM768** |
| client → proxy | MongoDB Node driver (Node 26) | OpenSSL 4.1 | TLS 1.3, **X25519MLKEM768** |
| client → proxy | any client offering only X25519 or P-256, or only TLS 1.2, with `require_post_quantum: true` | | **refused** |
| proxy → PostgreSQL | `postgres:18` (Debian trixie), `ssl_groups = 'X25519MLKEM768:X25519:prime256v1'` | OpenSSL 3.5 | TLS 1.3, **X25519MLKEM768** |
| proxy → MongoDB | `mongo:8` (8.x, Ubuntu 24.04) | OpenSSL 3.0.13 | TLS 1.3, **P-384 (classical)** |
| proxy → MongoDB | `mongo:9` (9.0.9, Ubuntu 26.04) | OpenSSL 3.5.5 | TLS 1.3, **X25519MLKEM768** |
| proxy → AWS KMS | `kms.us-east-1`, `kms.eu-west-1`, `kms-fips.us-east-1` | AWS | TLS 1.3, **X25519MLKEM768** |

Older client stacks (OpenSSL before 3.5, Java before 24, .NET on Windows before ML-KEM
support, Go before 1.24) negotiate a classical group. That's fine unless
`require_post_quantum` is on. Check the `client tls` log lines before you enable it.

## PostgreSQL 18 with OpenSSL 3.5

PostgreSQL 18 renamed `ssl_ecdh_curve` to **`ssl_groups`** and accepts a list. With
OpenSSL 3.5 or newer it can offer ML-KEM hybrids:

```conf
# postgresql.conf
ssl = on
ssl_cert_file = 'server.pem'
ssl_key_file = 'server.key'          # mode 0600, owned by postgres (or 0640 owned by root)
ssl_groups = 'X25519MLKEM768:X25519:prime256v1'
ssl_min_protocol_version = 'TLSv1.3' # optional; hybrids need TLS 1.3
```

- Check the OpenSSL version first. `SHOW ssl_library;` only says "OpenSSL", so run
  `ldd $(pg_config --bindir)/postgres | grep ssl` and check that library's version.
  Debian 13 (trixie), Ubuntu 26.04 and RHEL 10 ship OpenSSL 3.5. The official `postgres:18`
  image is built on trixie.
- If the OpenSSL is too old, PostgreSQL fails to load its SSL configuration because the
  group name is unknown. Drop `X25519MLKEM768` from the list on such systems.
- PostgreSQL 17 and older (`ssl_ecdh_curve`) accept a single classical curve only, so they
  cannot do post-quantum key exchange.
- Require TLS from the proxy with `hostssl` lines in `pg_hba.conf`, and point
  `postgres.upstream_tls.ca_file` at the CA that signed the server certificate.

`TestPGUpstreamTLS` runs exactly this setup in a `postgres:18` container. It checks that
the proxy verifies the certificate, negotiates X25519MLKEM768 and refuses a certificate
from another CA.

## MongoDB

MongoDB takes its TLS from the system OpenSSL on Linux. We tested rather than assumed:

- **MongoDB 8 images (Ubuntu 24.04, OpenSSL 3.0)** have no ML-KEM and negotiate a classical
  group (P-384 with Go's default key shares). The connection is still TLS 1.3 with a
  verified certificate.
- **MongoDB 9 images (Ubuntu 26.04, OpenSSL 3.5)** negotiate X25519MLKEM768 out of the box.
  No setting is needed or available: mongod uses OpenSSL's default group list.
- On macOS and Windows, MongoDB uses the platform TLS library (Secure Transport, SChannel)
  rather than OpenSSL. We did not test those.
- MongoDB 7 and later refuse `--tlsMode requireTLS` without a CA file (SERVER-72839). Use
  `--tlsCAFile` together with `--tlsAllowConnectionsWithoutCertificates`.

```sh
mongod --tlsMode requireTLS --tlsCertificateKeyFile /etc/mongo/server-with-key.pem \
       --tlsCAFile /etc/mongo/ca.pem --tlsAllowConnectionsWithoutCertificates
```

To get post-quantum key exchange on the proxy → MongoDB hop, run MongoDB on a Linux
distribution with OpenSSL 3.5 or newer, or keep that hop inside a trusted network.

## Certificates

Any PEM certificate and key work: from your own CA, ACME, or a cloud certificate service
that exports PEM. Certificates and keys are read at startup, so restart the proxy to rotate
them. For a quick test:

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 \
  -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
  -keyout server.key -out server.pem
chmod 600 server.key
psql "host=localhost port=6432 dbname=app user=app_rw sslmode=verify-full sslrootcert=server.pem"
```
