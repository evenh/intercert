# Configuration reference

intercert reads its configuration from these sources. The first source that has a key wins.

1. The flags of the command, for example `--database-url`.
2. The environment. The name is the key in uppercase with the prefix `INTERCERT_`, and `_` in
   place of `.` and `-`. For example, `INTERCERT_SERVER_DATABASE_URL` sets
   `server.database-url`.
3. The configuration file: `--config`, or `~/.intercert/config.yaml`. A missing default file
   is not an error.
4. The default value.

The lists `server.policy.keys`, `server.policy.rules` and `client.certificates` come only from
the configuration file. The server reads `server.policy` only at its first start with a new
database. A key that ends in `-file` holds the path of a file with a secret. The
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
| `server.dns-provider` | `-P`, `--dns-provider` | | DNS provider for DNS-01 challenges: `digitalocean`. The token comes from `DO_AUTH_TOKEN`. |
| `server.dns-propagation-delay` | `--dns-propagation-delay` | `0` | Time to wait after the server writes a DNS-01 record and before it checks propagation. |
| `server.dns-over-https` | `--dns-over-https` | | URL of a DNS over HTTPS resolver (RFC 8484), for example `https://1.1.1.1/dns-query`. The DNS queries of CertMagic go to it: the address of the ACME CA, the DNS-01 zone lookup and the propagation check. Postgres, the OIDC issuer and the API of the DNS provider use the system resolver. With a host name in the URL, the system resolver finds the address of the resolver. Without the key, CertMagic uses the system resolver and queries the authoritative nameservers on port 53. |
| `server.domains` | `-d`, `--domains` | | Domain allowlist: the domains that the server issues certificates for. Each name under a domain is also in the allowlist. |
| `server.expiry` | `-x`, `--expiry` | `30m` | Interval between two checks for certificates to renew. |
| `server.database-url` | `--database-url` | | Postgres connection URL. Required. pgx also reads `PGPASSWORD` and `PGPASSFILE`. |
| `server.encryption-key-file` | `--encryption-key-file` | | File with the base64 key that encrypts the stored values (`openssl rand -base64 32`). Required. |
| `server.port` | `-p`, `--port` | `6300` | TCP port of the gRPC API. |
| `server.http-addr` | `--http-addr` | `:6301` | Address of the HTTP listener: the web UI, `/healthz`, `/readyz` and `/metrics`. |
| `server.trusted-proxies` | `--trusted-proxies` | | Networks (CIDR) that can send a PROXY v2 header, for example `[10.0.0.0/8]`. Without it, the server refuses each header. |
| `server.shutdown-delay` | `--shutdown-delay` | `5s` | Time between SIGTERM and the stop of the gRPC listener. In this time `/readyz` gives 503. |
| `server.hostname` | `--hostname` | | DNS name of the server. Without a certificate file, the server gets its own certificate for this name, and the policy denies this name and each wildcard that covers it to all machines. |
| `server.tls-cert-file` | `--tls-cert-file` | | PEM file with the server certificate. Set it with `server.tls-key-file`. |
| `server.tls-key-file` | `--tls-key-file` | | PEM file with the key of the server certificate. |
| `server.identity-ca-cert-file` | `--identity-ca-cert-file` | | PEM file with the identity CA. Without it, the server makes a CA and keeps it in the database. |
| `server.identity-ca-key-file` | `--identity-ca-key-file` | | PEM file with the key of the identity CA. |
| `server.identity-lifetime` | `--identity-lifetime` | `720h` | Lifetime of an identity certificate, from `1h` to `8760h`. |

### `server.policy`

The README ("Policy") tells how the server uses these keys. These keys are the initial policy.
The first server that starts with a new database writes them to the database. After that, the
administrators manage the enrollment keys, the rules and the defaults in the web UI and with
`intercert admin`, and the server ignores these keys.

| Key | Default | Description |
|---|---|---|
| `server.policy.keys` | | Enrollment keys. Each has `name`, `sha256` (the hex SHA-256 of the key, from `printf %s "$KEY" | sha256sum`) and an optional `expires` (`2006-01-02`). |
| `server.policy.rules` | | Rules in order. Each has `match` (`names`, `hostnames`, `cidrs`, `keys`) and `action` (`allow`, `manual` or `deny`). |
| `server.policy.default-with-key` | `manual` | The action when no rule matches and the machine has a known enrollment key. |
| `server.policy.default-without-key` | `manual` | The action when no rule matches and the machine has no enrollment key. |

### `server.oidc`

Without `server.oidc.issuer`, the admin API and the web UI are off.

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
| `GOMEMLIMIT` | Soft memory limit of the Go runtime. Set it to the memory limit of the container. |

## Client (`intercert client` and `intercert client enroll`)

| Key | Flag | Default | Description |
|---|---|---|---|
| `client.host` | `-H`, `--host` | `localhost` | Host name of the server. |
| `client.port` | `-p`, `--port` | `6300` | gRPC port of the server. |
| `client.storage` | `-s`, `--storage` | `~/.intercert/client-data` | Directory for the identity and the state. |
| `client.enrollment-key-file` | `--enrollment-key-file` | | File with the enrollment key. The client reads it only to enroll. |
| `client.server-ca-file` | `--server-ca-file` | the system roots | PEM file with the CA certificates for the server certificate. |
| `client.metrics-addr` | `--metrics-addr` | | Address of the `/metrics` listener, for example `127.0.0.1:6302`. Off if empty. |
| `client.retry-period` | `--retry-period` | `336h` | How long the client tries again after a failed certificate request. The delay doubles from 1 second to 1 hour. Then the client asks again each hour. |
| `client.certificates` | | | Required. The DNS names, each with at least one output, hooks and a check address. See "Client outputs and hooks" in the README. |

`intercert client --service` runs the client under the Windows service control manager.

## Admin CLI (`intercert admin`)

| Key | Flag | Description |
|---|---|---|
| `admin.server` | `--server` | Address of the gRPC port, for example `intercert.example.com:6300`. |
| `admin.server-ca-file` | `--server-ca-file` | PEM file with the CA certificates for the server certificate. |
| `admin.issuer` | `--issuer` | URL of the OIDC issuer. |
| `admin.client-id` | `--client-id` | Client ID of the CLI. The app registration must allow public client flows. |
| `admin.scopes` | | Scopes of the device login, for example `[openid, profile, offline_access, api://<client ID>/admin]`. |
