# Configuration reference

intercert reads its configuration from these sources. The first source that has a key wins.

1. The flags of the command, for example `--database-url`.
2. The environment. The name is the key in uppercase with the prefix `INTERCERT_`, and `_` in
   place of `.` and `-`. For example, `INTERCERT_SERVER_DATABASE_URL` sets
   `server.database-url`.
3. The configuration file: `--config`, or `~/.intercert/config.yaml`. A missing default file
   is not an error. If the process has no home directory, there is no default file and no
   default storage directory. The admin command then does not cache its token.
4. The default value.

The list `client.certificates` comes only from the configuration file. The server has no
configuration for the policy. The administrators manage it in the web UI and with
`intercert admin`. A key that ends in `-file` holds the path of a file with a secret. The
secret itself is never a key.

## All commands

| Key | Flag | Default | Description |
|---|---|---|---|
| | `--config` | `~/.intercert/config.yaml` | The configuration file. |
| `debug` | `--debug` | `false` | Write debug messages to the log. |

## Server (`intercert serve`)

| Key | Flag | Default | Description |
|---|---|---|---|
| `server.agree` | `--agree` | `false` | Accept the Terms of Service of the ACME CA. The server does not start without it. |
| `server.email` | `-e`, `--email` | | Contact email for the ACME account. Required. |
| `server.directory` | `-D`, `--directory` | Let's Encrypt staging | URL of the ACME directory. For real certificates, use `https://acme-v02.api.letsencrypt.org/directory`. |
| `server.eab-key-id` | `--eab-key-id` | | Key ID of the External Account Binding (EAB). A commercial CA, for example DigiCert, gives it with the ACME directory URL. Set it together with `server.eab-mac-key-file`. |
| `server.eab-mac-key-file` | `--eab-mac-key-file` | | File with the HMAC key of the External Account Binding, base64url-encoded, as the CA gives it. The server reads the key from a file, so that it is not in the process list or the configuration file. |
| `server.dns-provider` | `-P`, `--dns-provider` | | DNS provider for DNS-01 challenges: `digitalocean`, `route53` or `clouddns` (Google Cloud DNS). The credentials come from the environment (see below). |
| `server.dns-propagation-delay` | `--dns-propagation-delay` | `0` | Time to wait after the server writes a DNS-01 record and before it queries the record. `0` means no wait, but `60s` if `server.dns-over-https` is set. A DNS over HTTPS resolver keeps a "not found" answer for the SOA minimum time of the zone. A query before the DNS provider has the record can then fail for a long time. |
| `server.dns-over-https` | `--dns-over-https` | | URL of a DNS over HTTPS resolver (RFC 8484), for example `https://1.1.1.1/dns-query`. The DNS queries of CertMagic go to it: the address of the ACME CA, the DNS-01 zone lookup and the propagation check. Postgres, the OIDC issuer and the API of the DNS provider use the system resolver. With a host name in the URL, the system resolver finds the address of the resolver. Without the key, CertMagic uses the system resolver and queries the authoritative nameservers on port 53. |
| `server.domains` | `-d`, `--domains` | | Required. Domain allowlist: the domains that the server issues certificates for. Each name under a domain is also in the allowlist. The server does not start without it. |
| `server.expiry` | `-x`, `--expiry` | `30m` | Interval between two checks for certificates to renew. |
| `server.database-url` | `--database-url` | | Postgres connection URL. Required. pgx also reads `PGPASSWORD` and `PGPASSFILE`. The server sets `application_name=intercert`, `statement_timeout=60000`, `lock_timeout=10000`, `idle_in_transaction_session_timeout=60000` and `client_connection_check_interval=10000` (milliseconds) on each connection. It also sets `tcp_keepalives_idle=30`, `tcp_keepalives_interval=10` and `tcp_keepalives_count=3` (seconds), so that Postgres ends the session of a stopped replica in about one minute. A parameter in the URL has priority. |
| `server.encryption-key-file` | `--encryption-key-file` | | File with the base64 key that encrypts the stored values (`openssl rand -base64 32`). Required. |
| `server.previous-encryption-key-file` | `--previous-encryption-key-file` | | File with the encryption key before a key rotation. The server can decrypt values with this key. It encrypts new values only with the key of `server.encryption-key-file`. Remove this key after the rotation. [docs/security.md](security.md) gives the procedure. |
| `server.port` | `-p`, `--port` | `6300` | TCP port of the gRPC API. |
| `server.http-addr` | `--http-addr` | `:6301` | Address of the HTTP listener: the web UI, `/healthz` and `/readyz`. |
| `server.metrics-addr` | `--metrics-addr` | `:6302` | Address of the `/metrics` listener. The listener has no authentication, so let only Prometheus reach it. Off if empty. |
| `server.trusted-proxies` | `--trusted-proxies` | | Networks (CIDR) that can send a PROXY v2 header, for example `[10.0.0.0/8]`. Without it, the server refuses each header. |
| `server.shutdown-delay` | `--shutdown-delay` | `5s` | Time between SIGTERM and the stop of the gRPC listener and the HTTP listeners. In this time `/readyz` gives 503. |
| `server.hostname` | `--hostname` | | DNS name of the server. Without a certificate file, the server gets its own certificate for this name, and the policy denies this name and each wildcard that covers it to all machines. |
| `server.tls-cert-file` | `--tls-cert-file` | | PEM file with the server certificate. Set it with `server.tls-key-file`. The server reads the file again each minute. It keeps the current certificate if the new pair is not valid or has expired, and writes an error to the log. |
| `server.tls-key-file` | `--tls-key-file` | | PEM file with the key of the server certificate. |
| `server.identity-ca-cert-file` | `--identity-ca-cert-file` | | PEM file with the identity CA. Without it, the server makes a CA and keeps it in the database. |
| `server.identity-ca-key-file` | `--identity-ca-key-file` | | PEM file with the key of the identity CA. |
| `server.identity-lifetime` | `--identity-lifetime` | `720h` | Lifetime of an identity certificate, from `1h` to `8760h`. |
| `server.database-max-connections` | `--database-max-connections` | `10` | The most connections of one replica to Postgres. Postgres allows 100 connections by default, so with the default value up to 9 replicas fit. A burst of requests waits for a free connection. |
| `server.history-retention` | `--history-retention` | `2160h` | How long the database keeps the audit, the ACME events, the orders of the machines and the data about old certificates (90 days). Not less than `168h`. Each replica removes older rows each hour. |
| `server.slack-webhook-url-file` | `--slack-webhook-url-file` | | File with the URL of a Slack incoming webhook. The URL must use https and is a secret. If it is empty, the server sends no messages. See [monitoring.md](monitoring.md#slack). |

### A commercial CA with External Account Binding

DigiCert, Sectigo, GlobalSign and other commercial CAs give ACME with External Account Binding
(EAB). The binding connects the ACME account of the server to your account at the CA. The CA then
applies your contract, your validation and your certificate type.

1. In the portal of the CA, make an ACME directory URL. In DigiCert CertCentral, go to
   **Automation > ACME Directory URLs**. The URL depends on the region of your account. Copy the
   URL that the portal shows.
2. Keep the key ID and the HMAC key that the portal shows. The portal shows the HMAC key one time.
3. Put the HMAC key in a file with mode `0400`, for example a Kubernetes Secret.
4. Make sure that the CA finished the validation of your organization. DigiCert refuses each
   order before that.
5. Set these keys:

```yaml
server:
  directory: <the ACME directory URL from the portal>
  eab-key-id: <the key ID>
  eab-mac-key-file: /etc/intercert/eab-mac-key
  email: ops@example.com
```

The server uses the binding only when it makes its ACME account. The database keeps the account
for each directory URL and email. If you change the directory URL or the email, the server makes
a new account with the binding at the next order. If you change only the binding, the server
keeps the old account.

### `server.oidc`

Without `server.oidc.issuer`, the admin API and the web UI are off. If the issuer is not available at the start, the server starts and logs an error. The admin API gives `Unavailable` and the web UI gives a 503 page. The server asks the issuer again at most each 31 seconds.

| Key | Default | Description |
|---|---|---|
| `server.oidc.issuer` | | URL of the OIDC issuer, for example `https://login.microsoftonline.com/<tenant ID>/v2.0`. |
| `server.oidc.client-id` | | Client ID of intercert. Required with the issuer. |
| `server.oidc.audience` | the client ID | The `aud` of the access tokens. |
| `server.oidc.scope` | `admin` | The scope that each access token must have in `scp` or `scope`. The admin API refuses a token without it, for example an ID token. |
| `server.oidc.role-claim` | `roles` | The claim with the roles. |
| `server.oidc.admin-roles` | | Roles that can decide. |
| `server.oidc.viewer-roles` | | Roles that can read. |
| `server.oidc.public-url` | | URL of the web UI. Without it, the UI is off. The redirect URL is `<public-url>/callback`. |
| `server.oidc.client-secret-file` | | File with the client secret of the UI. Without it, the UI uses PKCE only. |

### Other environment variables of the server

| Variable | Description |
|---|---|
| `DO_AUTH_TOKEN` | Token of the DigitalOcean API, for `dns-provider: digitalocean`. |
| `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_PROFILE` | For `dns-provider: route53`. Without them, the AWS SDK uses the role of the platform (IRSA, ECS, EC2). |
| `AWS_REGION`, `AWS_HOSTED_ZONE_ID` | For `route53`. The region is `us-east-1` if not set. The hosted zone ID is optional. The server finds the zone from the name if you do not set it. |
| `GCP_PROJECT` (or `GOOGLE_CLOUD_PROJECT`) | The project with the Cloud DNS zone, for `dns-provider: clouddns`. Required. |
| `GOOGLE_APPLICATION_CREDENTIALS` | File with the service account key, for `clouddns`. Without it, Google uses the service account of the platform (Workload Identity). The account needs `dns.changes.create`, `dns.resourceRecordSets.*` and `dns.managedZones.list`. |
| `GOMEMLIMIT` | Soft memory limit of the Go runtime. Set it to the memory limit of the container. |

## Client (`intercert client`)

| Key | Flag | Default | Description |
|---|---|---|---|
| `client.server` | `--server` | | Required. The address of the server as `host:port`, for example `intercert.example.com:6300`. The port is required. The host is also the TLS server name. The client does not start if the value has no host or a bad port. |
| `client.storage` | `-s`, `--storage` | `~/.intercert/client-data` | Directory for the identity and the state. |
| `client.enrollment-key-file` | `--enrollment-key-file` | | File with the enrollment key. The client reads it only to enroll. If the file does not exist, the client enrolls without a key. If the server does not accept the key, the client enrolls again without it. If the policy denies the machine without a key, the client asks again each hour. The service enrolls at the start if the machine has no identity. |
| `client.server-ca-file` | `--server-ca-file` | the system roots | PEM file with the CA certificates for the server certificate. |
| `client.metrics-addr` | `--metrics-addr` | | Address of the `/metrics` listener, for example `127.0.0.1:6302`. Off if empty. |
| `client.retry-period` | `--retry-period` | `336h` | How long the client tries again after a failed certificate request or a failed delivery (an output or a hook). The delay doubles from 1 second to 1 hour. Then the client asks again at each reconcile (each hour by default). |
| `client.certificates` | | | Required. The DNS names, each with at least one output, hooks and a check address. The client accepts at most 100 names. Each name must be a DNS name that the server supports, and the client makes sure of this when it starts. The client changes a name to lowercase and removes a final dot. See "Client outputs and hooks" in the README. |

`intercert client --service` runs the client under the Windows service control manager.

## Admin CLI (`intercert admin`)

| Key | Flag | Description |
|---|---|---|
| `admin.server` | `--server` | Address of the gRPC port, for example `intercert.example.com:6300`. |
| `admin.server-ca-file` | `--server-ca-file` | PEM file with the CA certificates for the server certificate. |
| `admin.issuer` | `--issuer` | URL of the OIDC issuer. |
| `admin.client-id` | `--client-id` | Client ID of the CLI. The app registration must allow public client flows. |
| `admin.scopes` | | Scopes of the device login, for example `[openid, profile, offline_access, api://<client ID>/admin]`. |
