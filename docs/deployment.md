# Deploy the server

The server is one binary in one container image. It runs on each platform that can run a
container or a process: Kubernetes, Docker Compose, systemd or a VM. This page gives what the
platform must supply. [deploy/compose](../deploy/compose) and [deploy/skiperator](../deploy/skiperator)
are two examples.

## What the server needs

- **Postgres.** Each replica connects to the same database. The server keeps all state there,
  so it needs no volume and no local files.
- **The encryption key.** Each replica reads the same key file. Keep a backup of the key apart
  from the database backup.
- **Outbound access:**
  - HTTPS to the ACME CA and to the API of the DNS provider: `api.digitalocean.com`,
    `route53.amazonaws.com` (also `sts.amazonaws.com` for a role), or `dns.googleapis.com` (also
    `oauth2.googleapis.com`).
  - DNS on port 53 to the authoritative nameservers of your domains. CertMagic asks them if the
    DNS-01 record is there. If a firewall blocks this, set `server.dns-over-https`. Then the DNS
    queries of CertMagic go over HTTPS to that resolver.
  - HTTPS to the OIDC issuer, if the admin API is on.
  - The certificate check of the server (the Check page and `intercert admin check`) connects
    from the server to the host that you give. If outbound rules allow only the hosts above, this
    check fails. Use the check on the machine (**Check now** or `--machine`). The machine
    connects to its own `check` address and needs no rule on the server.
- **A server certificate.** Set `server.hostname` to a name in the domain allowlist, and the
  server gets its own certificate. Or give a certificate file with `server.tls-cert-file`.

The image runs as `nobody`. The server writes no files, so a read-only root filesystem works.

## Ports

| Port | Protocol | Clients | Expose it |
|---|---|---|---|
| 6300 | gRPC over TLS 1.3 with client certificates | Machines, the admin CLI | To the machines, through a TCP load balancer. |
| 6301 | HTTP: the web UI, `/healthz`, `/readyz`, `/metrics` | Browsers, probes, Prometheus | Only the web UI, through a reverse proxy with TLS. |

`/metrics` has the DNS names and the machine states. Do not make it available outside your
network.

## Load balancer for the gRPC port

The machines authenticate with client certificates, so TLS must end in the server.

- Use a TCP (layer 4) load balancer, or TLS passthrough with SNI. A load balancer that
  terminates TLS removes the client certificate, and the server refuses the machine.
- The renewal stream of each machine stays open. The server and the client send a keepalive
  ping after one minute without traffic. Set the idle timeout of the load balancer to more than
  one minute. If the load balancer closes a stream, the client connects again. The hourly
  reconcile of the client gets each certificate that it did not get while the stream was closed.
- No sticky sessions are necessary. A renewal event gets to the stream on each replica.

### The address of the machine

The policy rules with `cidrs` and the last address of a machine need the address of the
machine. Use one of these methods:

- **Keep the source address.** For example, a Kubernetes Service with
  `externalTrafficPolicy: Local`, or a route without NAT.
- **Send a PROXY v2 header.** The server reads the header if the connection has one. The README
  ("PROXY protocol") tells how.

| Load balancer | Configuration |
|---|---|
| HAProxy | `send-proxy-v2` on each `server` line. |
| Envoy | The `envoy.transport_sockets.upstream_proxy_protocol` transport socket with `version: V2`. |
| Istio | A `DestinationRule` with `trafficPolicy.proxyProtocol.version: V2`. The rule applies to all ports of the host, so use a Service with only port 6300. See [deploy/skiperator/istio.yaml](../deploy/skiperator/istio.yaml). |
| Traefik | `proxyProtocol` with version 2 on the TCP service. |
| AWS Network Load Balancer | The target group attribute `proxy_protocol_v2.enabled`. |
| nginx (`stream`) | nginx sends only v1, and the server does not read v1. Do not set `proxy_protocol on`. |

> [!WARNING]
> The PROXY header has no protection. The server reads it only from `server.trusted-proxies`, so
> set this key to the networks of the load balancers. Also make sure that only the load balancer
> can connect to port 6300. Use a firewall or a network policy.

## Reverse proxy for the web UI

The UI is plain HTTP on port 6301. Put a reverse proxy with TLS in front of it, and set
`server.oidc.public-url` to the external URL.

The audit log of the UI takes the address of the browser from `X-Envoy-External-Address`, or
from the TCP peer. Envoy and Istio gateways set this header. If your proxy is not Envoy, remove
the header from each request, or a browser can write a false address in the log:

- HAProxy: `http-request del-header X-Envoy-External-Address`.
- nginx: `proxy_set_header X-Envoy-External-Address "";`.

The address is only for the log. It never authorizes a request.

## Probes, shutdown and replicas

- Use `/healthz` for the liveness probe and `/readyz` for the readiness probe.
- At SIGTERM, `/readyz` gives 503 at once. After `server.shutdown-delay`, the gRPC listener
  stops, and the calls in progress have 20 seconds to complete. Give the process at least
  `shutdown-delay` plus 20 seconds before the platform kills it.
- Run as many replicas as necessary. Locks in the database make sure that only one replica
  gets each certificate.
- Set `GOMEMLIMIT` to the memory limit of the container.

## Without containers

Install the binary, then run `intercert serve --config <file>` as a service, for example with
systemd. Use the same settings as for a container: the database URL, the key file, and the
ports above. [docs/ansible.md](ansible.md) gives a systemd unit for the client. For the server,
use `serve` in place of `client`, and a user that is not root. The server runs no hooks.
