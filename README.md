# intercert [![Go Report Card](https://goreportcard.com/badge/github.com/evenh/intercert)](https://goreportcard.com/report/github.com/evenh/intercert)

_Brings Let's Encrypt to LAN and other locked down environments._

---
**This is a work in progress (unstable). Contributions are very welcome!**

> [!WARNING]
> The connection between client and server is currently **plaintext and unauthenticated**.
> Any host that reaches the server port can request certificates, including private keys, for
> every whitelisted domain. Run it only on a network you fully trust. Transport security,
> machine identity and per-machine name authorization are being worked on.

## How it works

1. A server instance is running somewhere in your network infrastructure, with network access to
your DNS provider (currently DigitalOcean) and the ACME directory you'll want to use (Let's Encrypt most likely).
The server is configured with the DNS names you control (e.g. `somecompany.io` and `other.co`).
2. Clients are deployed on the machines where you need the certificates for your applications.
3. Certificates magically appear on the client machine in the directory you've configured.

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

See [AGENTS.md](AGENTS.md) for layout, commands and conventions.

```bash
make test   # go test -race ./...
make lint   # golangci-lint, config in .golangci.yml
```

CI (`.github/workflows/ci.yml`) runs the following on every push and pull request:
- `go vet` and the race tests;
- golangci-lint;
- a check that nothing depends on Kubernetes packages;
- cross-builds for Linux, macOS and Windows.

## Thanks

A huge thanks to these projects

- [certmagic](https://github.com/caddyserver/certmagic) - does the hard work for intercert
- [libdns](https://github.com/libdns/libdns) - provides the DNS provider interface
