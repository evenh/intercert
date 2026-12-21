# Deploy the server

The server is one binary in one container image. It runs on each platform that can run a
container or a process: Kubernetes, Docker Compose, systemd or a VM. This page gives what the
platform must supply. [hack/deploy/compose](../hack/deploy/compose) and [hack/deploy/skiperator](../hack/deploy/skiperator)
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
| 6301 | HTTP: the web UI, `/healthz`, `/readyz` | Browsers, probes | Only the web UI, through a reverse proxy with TLS. |
| 6302 | HTTP: `/metrics` (`server.metrics-addr`) | Prometheus | Do not expose it. Allow it only from Prometheus. |

`/metrics` has the DNS names and the machine states, and it has no authentication. Use a firewall,
a NetworkPolicy or a rule of the service mesh, so that only Prometheus can reach port 6302.

## Load balancer for the gRPC port

The machines authenticate with client certificates, so TLS must end in the server.

- Use a TCP (layer 4) load balancer, or TLS passthrough with SNI. A load balancer that
  terminates TLS removes the client certificate, and the server refuses the machine.
- The renewal stream of each machine stays open. The server and the client send a keepalive
  ping after one minute without traffic. Set the idle timeout of the load balancer to more than
  one minute. If the load balancer closes a stream, the client connects again. After each new
  connection, the client asks for each certificate, so it gets at once what it did not get while
  the stream was closed. The reconcile of the client (each hour by default, see "Settings" in the README) is the second protection. The server closes a stream that has a full queue, so that the client also reconciles then. The client connects again with a wait that has jitter (1 to 30 seconds), so that the machines do not all come back at the same time after a restart of the server. To make one machine reconcile now, use `intercert admin reconcile`.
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
| Istio | A `DestinationRule` with `trafficPolicy.proxyProtocol.version: V2`. The rule applies to all ports of the host, so use a Service with only port 6300. See [hack/deploy/skiperator/istio.yaml](../hack/deploy/skiperator/istio.yaml). |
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
- If the server certificate has expired or is not yet valid, `/readyz` gives 503.
  This applies to certificate files and to certificates from ACME.
- At SIGTERM, `/readyz` gives 503 at once. After `server.shutdown-delay`, the gRPC listener
  and the HTTP listeners stop, and the calls in progress have 20 seconds to complete. Give the process at least
  `shutdown-delay` plus 25 seconds before the platform kills it. The Skiperator example uses 40
  seconds for a margin.
- Run as many replicas as necessary. Locks in the database make sure that only one replica
  gets each certificate.
- Set `GOMEMLIMIT` to the memory limit of the container.

### Connections to Postgres

Each replica uses at most `server.database-max-connections` connections (default 10). One
of them is for the notification listener. A burst of requests waits for a free connection.

- The sum for all replicas must be less than `max_connections` of Postgres (default 100). A
  rolling update runs the old and the new replicas at the same time. Count `replicas + maxSurge`.
- A replica that waits for the storage lock of a certificate does not hold a connection.
- The pool keeps its idle connections for 5 minutes, so a burst does not open new connections.
- Each connection has a lock timeout of 10 seconds and a limit of 60 seconds for a transaction that
  is idle. A stuck transaction cannot hold a connection of the pool for a long time. In
  `pg_stat_activity`, the connections have the `application_name` `intercert`.
- Migrations run at the start of a replica, one file at a time. A migration waits 3 seconds for a
  table lock and then tries again, up to 10 times. A long query on another replica cannot block
  the tables for the new replica. During a rolling update, the old replicas run on the new schema.
  A migration must work for the old version too (add before you remove).
- Connect to Postgres directly, or through a pooler in session mode. The notification listener
  needs a session (`LISTEN`). In the transaction mode of PgBouncer, the notifications do not
  arrive. Then a lock waits up to 5 seconds, a renewal event comes only with the reconcile of
  the client, and a check request times out.

### What happens when something fails

| Event | Effect | What to do |
|---|---|---|
| A replica stops during an ACME order (killed, out of memory, lost node) | The lock of the certificate has a lease of 5 minutes, which is longer than a usual failover of Postgres. A replica that loses the lock logs an error and stops the refresh. Another replica gets the lock after the lease ends and starts a new order. The CA can count the first order. | Nothing. Look at the Insights page if orders fail. |
| SIGTERM during an ACME order | The server does not wait for an order. After the grace period, the process stops, and the effect is the same as above. | Give the pod `shutdown-delay` plus 25 seconds, at least. The example uses 40 seconds for a margin. |
| A replica stops during a forced renewal | The claim of the name has a lease of 1 minute, and the replica extends it each 20 seconds. After the replica stops, another replica can claim the name in not more than 1 minute. The automatic renewal is not affected. | Wait 1 minute. |
| The ACME order of the server certificate fails at the start | The server continues to run, and `/readyz` gives 503. The failed order pauses the name. The server orders again after the pause. | Read the log and the Insights page. Remove the pause if the cause is fixed. |
| Postgres restarts or fails over | Requests fail with `Unavailable`, and `/readyz` gives 503. The notification listener connects again with a delay of 1 to 30 seconds. | Nothing. After the new connection, the replica tells all streams to ask for their certificates again. |
| The network drops the connection of the listener without a close | The listener pings the connection each 20 seconds, and connects again if the ping takes more than 10 seconds. It then tells all streams to ask for their certificates again. | Nothing. |
| The renewing replica cannot send the notification | It tries 3 times. Other replicas can miss the renewal if all tries fail. | Nothing. The clients get the renewal at the next reconcile (each hour), or when the stream connects again. |
| A name waits after a failed order | No replica orders it, also not the automatic renewals. | Use **Try now** on the Insights page, or `intercert admin resume`, when you have corrected the fault. |
| A machine asks for a certificate during a renewal on another replica | CertMagic saves the certificate and the key with separate writes. A load in between can see the new certificate and the old key. The server loads again up to 5 times, over 1.5 seconds. | Nothing. |
| A machine stops waiting during an ACME order | The order continues for the other machines that wait for the same name. It stops after 10 minutes. | Nothing. |
| Two replicas have different encryption keys | A replica cannot decrypt the values of the other. | Give all replicas the same key file. |
| The clocks of the replicas differ | No effect. The database clock decides the locks, the limits and the waits. | Nothing. |
| An administrator revokes or denies a machine | Each replica keeps the state of a machine for up to 30 seconds. A revoked machine can still call a replica for that time. | Wait 30 seconds. |
| An administrator changes a rule, a key or a name | No replica caches the policy. The change applies at the next request. | Nothing. |

The tests in `pkg/server/chaos_test.go` start three replicas on one database, with a fake CA, and
make many machines ask for the same names at the same time. They make sure that each name gets one
order, that a failed order stops the other replicas, and that the connections stay within the limit.
Run them with the race detector:

```bash
INTERCERT_TEST_DATABASE_URL=postgres://... go test -race -run 'Replicas|Maintenance|ManyNames|FailedOrder|Leader' ./pkg/server
```

## Without containers

Install the binary, then run `intercert serve --config <file>` as a service, for example with
systemd. Use the same settings as for a container: the database URL, the key file, and the
ports above. [docs/ansible.md](ansible.md) gives a systemd unit for the client. For the server,
use `serve` in place of `client`, and a user that is not root. The server runs no hooks.
