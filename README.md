# intercert [![Go Report Card](https://goreportcard.com/badge/github.com/evenh/intercert)](https://goreportcard.com/report/github.com/evenh/intercert)

_ACME certificates (Let's Encrypt) for machines on a private network._

---
**This project is not stable yet. Contributions are welcome.**

> [!WARNING]
> intercert cannot be used yet. The client cannot enroll, so it has no identity to connect
> with.

## How it works

intercert gets certificates for machines that the ACME CA cannot reach.

1. The server runs in your network. It must have access to your DNS provider (DigitalOcean)
   and to the ACME directory (usually Let's Encrypt).
2. The domain allowlist of the server contains the domains that you control, for example
   `somecompany.io` and `other.co`.
3. A client runs on each machine that needs certificates.
4. The server gets each certificate with a DNS-01 challenge and sends it to the client.
5. The client writes the certificate and its private key to its certificate directory.
   New certificate keys are ECDSA P-384.
6. When the server renews a certificate, it sends an event to the clients that use it.
   The clients then get the new certificate.

## Server configuration

The server keeps all state in Postgres: the ACME account, the certificates, the private keys
and the locks. Many replicas can use one database. Locks in the database make sure that only
one replica gets or renews each certificate.

The server encrypts each stored value with AES-256-GCM. Make a key file:

```bash
openssl rand -base64 32 > encryption.key
chmod 600 encryption.key
```

> [!CAUTION]
> Keep a backup of the key file apart from the database backup. Without the key, the server
> cannot decrypt the stored keys and must get all certificates again.

Start the server with the database and the key file:

```bash
intercert serve --database-url 'postgres://intercert@db/intercert' --encryption-key-file encryption.key
```

You can also set `server.database-url` and `server.encryption-key-file` in
`~/.intercert/config.yaml`. The server applies the database migrations at start.

### TLS

The connection uses TLS 1.3 with P-384 key exchange (CNSA 1.0). The server gets its certificate
from one of these sources:

- **Files** (`--tls-cert-file` and `--tls-key-file`), for example a Secret from cert-manager. The
  server reads the files again every minute. If the new pair is not valid, the server keeps the
  current one.
- **CertMagic** (`--hostname`). The server gets a certificate for its own name with DNS-01. The
  name must be in the domain allowlist.

Each machine authenticates with a client certificate from the **identity CA** of the server:

- If `--identity-ca-cert-file` and `--identity-ca-key-file` are set, the server uses that CA.
- If not, the server makes an ECDSA P-384 CA at the first start. It keeps the CA in the
  database, encrypted.

The server accepts calls only from approved machines. A revoke takes effect on all replicas in
30 seconds. The gRPC health service works without a client certificate.

The client trusts the system roots. If the server certificate comes from a private CA, set
`--server-ca-file` on the client.

## Deployment diagram

```
                                                                                        
                                             LAN                                        
  +------------------------------------------------------------------------------------+
  |                                                                                    |
  |                                                                                    |
  |                                                                                    |
  |                     Server 1                                                       |
  |  +--------------------------------------------+                                    |
  |  |                                            |                                    |
  |  | my-db.somecompany.io                       |                                    |
  |  |  app1.somecompany.io   intercert (client)  |                                    |
  |  |  app2.somecompany.io                       |          +-----------------------+ |
  |  +--------------------------------------------+----------|                       | |
  |                                                          |                       | |
  |                     Server N                             |   intercert (server)  | |
  |  +--------------------------------------------+----------|                       | |
  |  |                                            |          +-----------------------+ |
  |  | redis.somecompany.io                       |           /                   |    |
  |  |    intranet.other.co   intercert (client)  |          /                    |    |
  |  |                                            |         /                     |    |
  |  +--------------------------------------------+        /                      |    |
  |                                                       /                       |    |
  +------------------------------------------------------/------------------------|----+
                                      +------------------        +----------------|-+   
                                      |                 |        |                  |   
                                      |   DNS-provider  |        |   ACME provider  |   
                                      |                 |        |                  |   
                                      +-----------------+        +------------------+                                                   
```

## Development

[AGENTS.md](AGENTS.md) gives the layout, the commands and the conventions of the project.

```bash
make test   # go test -race ./...
make lint   # golangci-lint, configuration in .golangci.yml
```

CI (`.github/workflows/ci.yml`) runs on each push and each pull request. It does these checks:
- `go vet` and the race tests.
- golangci-lint.
- A check that no package depends on Kubernetes packages.
- Builds for Linux, macOS and Windows.

## Thanks

intercert uses these projects:

- [certmagic](https://github.com/caddyserver/certmagic) gets and renews the certificates.
- [libdns](https://github.com/libdns/libdns) gives the interface to the DNS providers.
