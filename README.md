# intercert [![Go Report Card](https://goreportcard.com/badge/github.com/evenh/intercert)](https://goreportcard.com/report/github.com/evenh/intercert)

_ACME certificates (Let's Encrypt) for machines on a private network._

---
**This project is not stable yet. Contributions are welcome.**

> [!WARNING]
> Do not use intercert on a network that you do not fully trust.
> The connection between the client and the server has no encryption and no authentication.
> Any host that can reach the server port can get certificates and private keys for all
> domains in the domain allowlist.

## How it works

intercert gets certificates for machines that the ACME CA cannot reach.

1. The server runs in your network. It must have access to your DNS provider (DigitalOcean)
   and to the ACME directory (usually Let's Encrypt).
2. The domain allowlist of the server contains the domains that you control, for example
   `somecompany.io` and `other.co`.
3. A client runs on each machine that needs certificates.
4. The server gets each certificate with a DNS-01 challenge and sends it to the client.
5. The client writes the certificate and its private key to its certificate directory.
6. When the server renews a certificate, it sends an event to the clients that use it.
   The clients then get the new certificate.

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
