# intercert on Skiperator

These files are an example. They deploy the intercert server on a cluster with
[Skiperator](https://github.com/kartverket/skiperator) and Istio. For other platforms, read
[docs/deployment.md](../../../docs/deployment.md).

| File | Contents |
|---|---|
| `application.yaml` | The `Application`: two replicas, probes, metrics, the ingress of the web UI, the gRPC port and the access policy. |
| `config.yaml` | The `ConfigMap` with `config.yaml`, and an `ExternalSecret` for the encryption key, the DNS provider token and the database password. |
| `istio.yaml` | A `ListenerSet` and a `TLSRoute` for TLS passthrough of the gRPC port, a `Service` and a `DestinationRule` that add a PROXY v2 header on that port only, and a rule that keeps the metrics port 6302 off the ingress. |

Skiperator gives the rest: the PodDisruptionBudget, topology spread, a non-root pod with a
read-only root filesystem, the default deny network policy, the `ServiceMonitor` and the
ingress with a Let's Encrypt certificate. intercert writes no local files, so it needs no
volume.

## Before the first deployment

1. Make a Postgres database outside the cluster. Put its host name in `server.database-url`, and
   its IP address in the external rule of the `accessPolicy`. Skiperator needs the IP address
   for a TCP rule.
2. Make the app registration in Entra ID with Azurerator, in the secret `intercert-azure`.
   Make sure that the app registration has these settings. If Azurerator cannot set one, set
   it by hand:
   - `requestedAccessTokenVersion: 2`. If not, the issuer of the access tokens does not match.
   - The app roles `intercert.admin` and `intercert.read`.
   - An exposed scope for the CLI, for example `api://<client ID>/admin`.
   - "Allow public client flows", for the device login of the CLI.
   - The redirect URL `https://intercert.corp.example/callback`.
3. Put the encryption key (`openssl rand -base64 32`), the DigitalOcean token and the database
   password in the secret store. Keep a backup of the encryption key apart from the database
   backup.
4. Make sure that the namespace has the Istio revision label of the cluster, for example
   `istio.io/rev: asm-stable`. If not, the replicas get no sidecar.
5. Make sure that the Gateway `istio-external` accepts listeners from other namespaces
   (`allowedListeners`). The `ListenerSet` adds port 6300 to the Service of the gateway.
   HAProxy must send port 6300 to the gateway with a PROXY v2 header, as for the other ports.
6. Make sure that the pods of the gateway have the label `app: istio-ingress-external`. The
   network policy of Skiperator allows only pods with this label. If the pods do not have it,
   the gateway cannot connect to the replicas.

## Make sure of these items on the cluster

- **Only the gateway reaches port 6300.** The server reads a PROXY header from
  `server.trusted-proxies` only. Set it in `config.yaml` to the pod network of the gateway. The
  header has no protection, so another pod in that network can send a false address. The
  `accessPolicy` allows only the gateway. Make sure that no other network policy opens the port.
- **The port has no sidecar.** The annotation `traffic.sidecar.istio.io/excludeInboundPorts`
  removes the port from the sidecar, so the STRICT `PeerAuthentication` of the namespace does
  not apply to it. Make sure that a call from the gateway gets to the replica.
- **The address of the machine.** Call `intercert admin machines` after the first enrollment.
  The address must be the address of the machine, not an address of the gateway.
- **DNS propagation.** CertMagic asks the authoritative nameservers of the domain on port 53 if
  the DNS-01 record is there. If the network policy blocks port 53 to them, set
  `server.dns-propagation-delay` and allow the traffic, or the validation fails.
- **The certificate check.** The server connects to the hosts for the Check page. The access
  policy blocks most of them. Use Check now on the page of a machine, so the machine checks.

## Optional: an identity CA with the name of the organization

By default, the server makes the identity CA and keeps it in the database. To show the name of
the organization in the logs of the machines, make the CA with cert-manager: a self-signed
`Issuer`, then a `Certificate` with `isCA: true` and the subject of the organization. Mount its
secret with `filesFrom` and set `server.identity-ca-cert-file` and
`server.identity-ca-key-file`.
