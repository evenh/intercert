# intercert [![Go Report Card](https://goreportcard.com/badge/github.com/evenh/intercert)](https://goreportcard.com/report/github.com/evenh/intercert)

_ACME certificates (Let's Encrypt) for machines on a private network._

---
**This project is not stable yet. Contributions are welcome.**

> [!WARNING]
> intercert has no release yet. Test it with the staging directory of Let's Encrypt (the
> default) before you use real certificates.

## How it works

intercert gets certificates for machines that the ACME CA cannot reach.

1. The server runs in your network. It must have access to your DNS provider
   (DigitalOcean, Amazon Route 53 or Google Cloud DNS) and to the ACME directory (usually
   Let's Encrypt).
2. The domain allowlist of the server contains the domains that you control, for example
   `somecompany.io` and `other.co`.
3. A client runs on each machine that needs certificates.
4. The server gets each certificate with a DNS-01 challenge. Before it sends the certificate and key,
   it reads the machine and policy again. This also applies to certificates in storage.
5. The client writes the certificate and its private key to its outputs, for example PEM files
   or the Windows certificate store. Then it runs the hooks. New certificate keys are ECDSA
   P-384.
6. When the server renews a certificate, it sends an event to the clients that use it, on all
   replicas. The clients then get the new certificate.
7. At each reconcile (each hour by default), the client asks for all its names again. It writes an output only if the
   output does not have the certificate. Thus it also gets a certificate that it missed, for example an early
   renewal that the CA asked for (ARI). The client also asks again after each new renewal
   stream, and when an operator sends `SIGHUP` to the client (not on Windows).
8. If a request fails, the client tries again with a delay that doubles from 1 second to 1
   hour. The log tells the time of the next attempt (`next_attempt`). After `--retry-period`
   (default 14 days), the retries stop and only the reconcile of step 7 continues. A
   decision of the policy gets no retry. An event from the server does not wait for a scheduled
   retry. It runs at once. When an administrator allows a name, or changes the policy, the server
   sends an event to the machines, so they do not wait for the reconcile.
9. If a renewal stream has a full queue, the server closes it. The client connects again after
   1 second at the first try, with a longer wait after each failure, up to 30 seconds. After each
   connection, it asks for each certificate.

## Server configuration

The server keeps all state in Postgres: the ACME account, the certificates, the private keys
and the locks. Many replicas can use one database. Locks in the database make sure that only
one replica gets or renews each certificate. Each replica uses at most
`--database-max-connections` connections (default 10). A burst of requests waits for a free
connection. Postgres allows 100 connections by default, so the default value fits 9 replicas.

The server encrypts each stored value with AES-256-GCM. Make a key file:

```bash
openssl rand -base64 32 > encryption.key
chmod 600 encryption.key
```

> [!CAUTION]
> Keep a backup of the key file apart from the database backup. Without the key, the server
> cannot decrypt the stored keys and must get all certificates again.

Start the server with the database, the key file and a contact email for the ACME account:

```bash
intercert serve --agree --email ops@example.com \
  --database-url 'postgres://intercert@db/intercert' --encryption-key-file encryption.key
```

If a DNS-01 validation fails because a nameserver does not have the record yet, set
`--dns-propagation-delay`, for example `30s`. The server then waits before it checks the record.

If a firewall policy allows DNS over HTTPS only, set `--dns-over-https` to a resolver, for
example `https://1.1.1.1/dns-query`. Then the DNS queries of CertMagic go to this resolver: the
address of the ACME CA, the DNS-01 zone lookup and the propagation check. Postgres, the OIDC
issuer and the API of the DNS provider use the system resolver. If the URL has a host name, the
server finds its address with the system resolver. A resolver caches a "not found" answer for the
SOA minimum time of the zone, and the server checks only this resolver. If the first check comes
before the DNS provider has the record, a new order can fail for a long time. Thus the server
waits 60 seconds before the check if `--dns-over-https` is set and `--dns-propagation-delay` is
`0`. Route 53 says that a change usually reaches all name servers within 60 seconds. DigitalOcean
and Google Cloud DNS give no figure, and 60 seconds is also the usual value of other ACME clients.
If a new name still fails, set a longer `--dns-propagation-delay`.

The server asks the ACME CA for the smallest chain: the leaf and the intermediate, without
cross-signed roots. The clients of the machines must trust the root of the intermediate.

You can also set `server.database-url` and `server.encryption-key-file` in
`~/.intercert/config.yaml`. The server applies the database migrations at start.

Each configuration key can also come from an environment variable. The name is the key in
uppercase with the prefix `INTERCERT_`, and `_` in place of `.` and `-`. For example,
`INTERCERT_SERVER_DATABASE_URL` sets `server.database-url`. A flag has priority over the
environment, and the environment has priority over the configuration file. The lists
`client.certificates` comes only from the file.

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
30 seconds. An open renewal stream reads the state of the machine at each event, and closes if
the machine is not approved. The gRPC health service works without a client certificate.

The client trusts the system roots. If the server certificate comes from a private CA, set
`--server-ca-file` on the client.

The client logs the certificate of the server at each TLS handshake: the subject, the issuer
and the SHA-256 fingerprint. After each enrollment or renewal, it logs the subject and the key
ID of the identity CA. Thus the logs of the machine show who controls the server.

### PROXY protocol

A TLS passthrough load balancer, for example HAProxy or an Istio gateway, hides the address of
the machine. Then the policy rules with `cidrs` and the last address of a machine do not work. Thus
the server reads a PROXY v2 header at the start of each gRPC connection, if the connection has
one. Configure the load balancer to send a v2 header, and set `server.trusted-proxies` to the
networks of the load balancers. Without `server.trusted-proxies`, the server refuses each
header.
[docs/deployment.md](docs/deployment.md) gives the configuration for some load balancers.

- The header is optional. Machines can connect through the load balancer with a header and
  directly without one. A connection without a header keeps its own address.
- The address in the header becomes the address of the machine. A `LOCAL` header, for example
  from a health check of the load balancer, keeps the address of the connection.
- The server does not read v1 headers. It closes a connection with a v2 signature but a header
  that is not valid.
- The header has no protection. Thus the server reads it only from `server.trusted-proxies`.
  A connection from another address with a header gets an error and closes. A connection
  without a header still works from each address.

### Health and metrics

The server has an HTTP listener on `--http-addr` (default `:6301`):

- `GET /healthz` gives 200 while the process runs. Use it for the liveness probe.
- `GET /readyz` gives 200 when the gRPC listener accepts calls, the server certificate is within
  its validity period and the database is available. Use it for the readiness probe.

The listeners start at once. CertMagic gets the server certificate in the background. If this
fails, CertMagic tries again with a backoff, and the server continues to run. Until the server
has its certificate, TLS handshakes fail and `/readyz` gives 503.

At SIGTERM, `/readyz` gives 503 at once. After `--shutdown-delay` (default `5s`), the server
stops the gRPC listener and the HTTP listeners. The calls in progress then have 20 seconds to complete.

The server serves `GET /metrics` on a separate listener, `--metrics-addr` (default `:6302`). This
listener has no authentication. Let only Prometheus reach it. The metrics tell the expiry and the renewal time of
each certificate, the state of the machines and of the certificates on them, the use of the rate
limits of the CA, and the names that wait after a failed order. No label has a serial number.
[docs/monitoring.md](docs/monitoring.md) lists all metrics of the server and of the client. The file
[hack/deploy/prometheus/alerts.yaml](hack/deploy/prometheus/alerts.yaml) has alert rules for the lifetime of the certificates and for
the other faults, in the style of cert-manager. The client serves `/metrics` if you set
`--metrics-addr`, for example `127.0.0.1:6302`.
To monitor the client with Zabbix 7.0, read [docs/zabbix.md](docs/zabbix.md).

The server can post to a Slack incoming webhook (`server.slack-webhook-url-file`). It posts when an
ACME order failed and the name waits, when a machine waits for approval, and when a certificate
has less than 20 percent of its lifetime left. Each message goes out one time for all replicas.

### Audit log

The server writes one audit event for each call from a machine, also for a refused call. Health
checks and `Ping` get no event. A stream gets one event when it starts and one when it ends.
Each event is a log line with these fields:

| Field | Value |
|---|---|
| `log_type` | Always `audit`. Use it to select the events in a log collector, for example Alloy. |
| `event` | `call`, `stream_start` or `stream_end`. |
| `method` | The gRPC method, for example `IssueCert`. |
| `ip` | The address of the machine. |
| `code` | The gRPC status code, for example `OK` or `PermissionDenied`. |
| `machine_id` | The machine ID, if known. |
| `hostname`, `dns_name`, `dns_names` | The fields of the request, if the request has them. |
| `state` | The enrollment state of the response, if it has one. |
| `error` | The status message, if the call failed. |
| `duration` | The time of the call. |

The events contain no keys, CSRs or certificates.

### History

The database keeps the audit of the administrators, the ACME events, the orders of the
machines and the data about the certificates that the server got for 90 days. Set `server.history-retention` to change this. The least value is 7 days,
because the Insights page counts the orders of 7 days. Each replica removes the older rows at
start and then each hour.

## Enroll a machine

Each machine has its own ECDSA P-384 key in `<storage>/identity/key.pem`. The key never leaves
the machine. The server signs an identity certificate for the key after it approves the machine.
The identity certificate is valid for 30 days. To change this time, set `--identity-lifetime`
on the server (from `1h` to `8760h`). The client renews the certificate at 2/3 of its lifetime.

The server records the hostname that the machine sent at its first enrollment. A later
enrollment cannot change it. If a machine sends another hostname, the server keeps the first
and logs the new one. A pending machine with another hostname does not become approved. The
server also records
the time and the source address of the last call. Behind a load balancer, the address is
correct only if the load balancer keeps the source address or sends a PROXY header (see
"PROXY protocol").

1. Make an enrollment key. Use the web UI (Keys, then Make key) or the command line:

   ```bash
   intercert admin key-create ansible-prod --expires 2027-06-30
   ```

   The server shows the key once and keeps only its hash. The expiry is optional. It is a date,
   valid until the end of the day in UTC, or an RFC 3339 time, for example
   `2027-06-30T15:00:00+02:00`. `--max-uses N` limits the number of new machines that the key can
   enroll. `--max-uses 1` makes a key that works one time. A machine that enrolls again with the
   same key uses no use. If the key has no uses left, a new machine gets the same error as for an
   unknown key. The rules for the key continue to apply to the machines that enrolled with it.

2. Add a rule that allows the key. Use the web UI (Policy) or the command line:

   ```bash
   intercert admin rule-add --action allow --key ansible-prod --name '*.example.com'
   ```

   Without a rule, a known key does not approve the machine. The rule also limits the names
   that the key can get.

3. Put the key in a file on the machine, for example from Ansible Vault.
4. Set `client.server` and `client.enrollment-key-file` in the configuration of the client.
   Then start the service. The `server` value has the form `host:port`, for example
   `intercert.example.com:6300`. The port is required.

If a rule allows the key, the server approves the machine at once. Otherwise the machine stays
pending, and the client waits until an administrator approves it. The client log shows the state.
The service enrolls only if the machine has no valid identity. At each later start, it logs "already enrolled"
with the machine ID. The machine sends its DNS names (the names in `certificates`) with the
enrollment.

Enrollment needs no client certificate, so the server limits it. At most 1000 machines can be
pending. Then the server refuses a new machine that stays pending (`ResourceExhausted`). A
machine with a key that approves it can still enroll. A refused enrollment key always gives
the same error. The log of the server tells why.

The server also limits each machine:

- At most 100 DNS names wait for an administrator. Then a new name gets `ResourceExhausted`.
- At most 10 new names in one hour for each machine, for all replicas together. A name that has a
  certificate in storage does not count. A machine that asks again for a name does not use the
  limit again.
- No new order if the orders of all replicas used up a rate limit of the CA (see "Insights").
  The server counts the orders in the database. The machine gets `ResourceExhausted` and asks
  again later.
- At most 4 renewal streams, each with at most 100 names.
- A status report counts only for the names that the machine can have.

## Client outputs and hooks

Each DNS name of the client has an entry in `certificates`, with its outputs and hooks. Each
entry must have at least one output.

```yaml
client:
  server: intercert.example.com:6300
  certificates:
    - name: www.example.com
      outputs:
        - type: pem                 # The chain and the key in two files.
          cert: /etc/nginx/tls/www.crt
          key: /etc/nginx/tls/www.key   # Must not be the same file as cert. Use pem-bundle for one file.
          mode: "0640"              # Octal, in quotes. The default is "0600". Others get no access.
          group: nginx              # Not used on Windows.
        - type: pem-bundle          # The key and the chain in one file, for HAProxy.
          path: /etc/haproxy/www.pem
      hooks:
        - command: ["systemctl", "reload", "nginx"]
          timeout: 30s              # The default is 1m.
    - name: app.example.com
      outputs:
        - type: pkcs12              # .pfx or .p12, for IIS, Java and .NET.
          path: 'C:\intercert\app.pfx'
          password_file: 'C:\intercert\pfx.pass'   # Required. Java needs a password.
          legacy: false             # true gives 3DES, for Windows Server 2016.
        - type: windows-store       # LocalMachine\My. Only on Windows.
          store: My
      hooks:
        - command: ["powershell.exe", "-NoProfile", "-File", 'C:\intercert\bind-iis.ps1']
      check: 127.0.0.1:443          # Optional. See "Certificate status" below.
```

The client processes one certificate request at a time for each DNS name. Different names can run
in parallel. For separate PEM files, the certificate and key paths must stay distinct even through
symbolic links to directories.

The client writes each file to a temporary file and renames it. If a file has the right chain but
the wrong mode or group, the client changes the mode or the group in place and does not run the
hooks. If the chain or the `legacy` setting differs, the client writes the file again and runs the
hooks. An unknown type or field stops the client at the start.

The hooks of a name run in order after a new certificate. The client runs a command without a
shell. A hook gets these environment variables:

- `INTERCERT_NAME`, `INTERCERT_SERIAL` (uppercase hex, as `openssl x509 -serial` and the web UI
  show it), `INTERCERT_THUMBPRINT` (SHA-1, as Windows shows it) and `INTERCERT_NOT_AFTER`.
- From the outputs: `INTERCERT_CERT_PATH`, `INTERCERT_KEY_PATH`, `INTERCERT_BUNDLE_PATH`,
  `INTERCERT_PFX_PATH` and `INTERCERT_STORE`. If two outputs of the same type set the same
  variable, the last output wins.

If a hook fails, the client logs the first 1024 bytes of its output, and does not run the next
hooks. A failed output or a failed hook gets the same retries as a failed request: the first
retry comes after 1 second, and the delay doubles up to 1 hour. After `--retry-period`, only the
reconcile tries again. The client also runs the hooks again after a restart, until they succeed
once for the certificate. If an output fails, the hooks do not run. Hooks come only from the local
configuration file, never from the server. [docs/hooks/bind-iis.ps1](docs/hooks/bind-iis.ps1)
binds the certificate to an IIS site.

### Certificate checks

intercert has three ways to make sure that a machine uses the current certificate:

| Check | Who connects | When | Where you see it |
|---|---|---|---|
| Delivery report | The client connects to its own `check` address. | After each delivery, and at each reconcile. | The state of the certificate on the page of the machine. |
| **Check now** | The same client check, started by an administrator. | At once, through the renewal stream. | The page of the machine. |
| Server check | The server connects to the host. | When an administrator asks. | The Check page and `intercert admin check`. |

Use the delivery report for each day. It needs a `check` address in the configuration of the client.
Use **Check now** to make sure of a fix. Use the server check only if the server can reach the host.
Each check compares the certificate with the certificate that the server has now. See "Certificate
status" for the states and "Certificate check" for the server check.

### Certificate status

After each delivery, the client reports the state of the certificate to the server. The reconcile
delivers each name, so a report comes at least once in each reconcile interval (see "Settings").
A report has:

- The serial and the SHA-256 fingerprint of the certificate that the outputs have.
- If the certificate has a `check` address: the certificate that the address shows. The client
  connects with TLS and sends the name of the certificate (no name for a wildcard). The
  hooks run before the check, so the check sees the result of the hooks.

The web UI and the CLI show each machine with its host name and an online indicator. A machine is
online if the server saw it in the last minute. A machine with an open renewal stream is seen every
20 seconds. A machine that the server did not see for more than one minute shows as offline.
The machine list shows the counts of online and offline machines. Click a column header to sort
by it, and click again to reverse the order. Without a sort, the machines that wait for a
decision come first.

The page of a machine in the web UI shows the reports with a state:

| State | Meaning |
|---|---|
| `current` | The check address shows the certificate that intercert has now. |
| `delivered` | The outputs have the current certificate. The certificate has no check address. |
| `outdated` | The check address or the outputs have another certificate. |
| `check failed` | The client did not get a certificate from the check address. |
| `unknown` | intercert has no certificate for the name now. |

**Check now** sends a check request to the machine through its renewal stream. The request goes
to the replica that has the stream through Postgres `NOTIFY`. The machine answers in not more
than 15 seconds, or the check fails. The machine connects only to the `check` address in its
own configuration, never to an address from the server.

### Web servers

[docs/webservers.md](docs/webservers.md) gives the configuration of the client for nginx, Apache and
HAProxy on Linux. Each server loads the new certificate without a restart.

### Windows service

The client can run as a Windows service, as LocalSystem. [docs/windows.md](docs/windows.md) gives the
steps: the directory and its access list, the configuration for IIS, the enrollment, `sc.exe`
with the recovery actions, the log file and the update. In short:

```powershell
sc.exe create intercert binPath= "C:\intercert\intercert.exe client --service --config C:\intercert\config.yaml" start= delayed-auto
sc.exe failure intercert reset= 86400 actions= restart/60000/restart/60000/restart/300000
sc.exe failureflag intercert 1
sc.exe start intercert
```

On Linux, use the `.deb` or `.rpm` package and its systemd unit (see [docs/systemd.md](docs/systemd.md)),
or install with Ansible (see [docs/ansible.md](docs/ansible.md)). On macOS, use launchd.

## Policy

The policy decides each enrollment and each DNS name. The server applies it at each certificate
request and at each renewal event. Thus a change of the policy applies at the next request.

The enrollment keys, the rules and the two defaults are in the database. The administrators
manage them in the web UI and with `intercert admin`. The server has no configuration for the
policy. A new database has no keys and no rules, and both defaults are `manual`. Thus the server
approves nothing until an administrator decides or adds a rule. Without OIDC, no administrator
can decide.

1. The domain allowlist applies first. A name that is not in it is denied.
2. The rules apply in order. The first rule that matches decides.
3. If no rule matches, `default-with-key` or `default-without-key` decides. Both are `manual` by
   default. Names have no owner, so a machine with `allow` can get each name in the allowlist.

A rule has these fields in the web UI and in the commands of `intercert admin`:

```bash
intercert admin rule-add --action manual --name '**.pci.example.com'   # also with a key
intercert admin rule-add --action allow --name '*.db.example.com' --key ansible-prod --cidr 10.20.0.0/16
intercert admin rule-add --action deny --hostname 'lab-*'
intercert admin policy-defaults --with-key manual --without-key manual
```

- Each match field is optional. All fields that are set must match. One value in a field must
  match.
- `names` compares label by label. A `*` (or another glob such as `web-*`) matches exactly one
  label. `**` as the first label matches one or more labels. `example.com` itself needs its own
  pattern.

  | Pattern | Matches | Does not match |
  |---|---|---|
  | `*.example.com` | `a.example.com`, `*.example.com` | `a.b.example.com`, `example.com` |
  | `**.example.com` | `a.example.com`, `a.b.example.com`, `*.a.example.com` | `example.com` |
  | `web-*.example.com` | `web-1.example.com` | `*.example.com`, `web-1.a.example.com` |

- `hostnames` are globs on the whole hostname. A `*` also matches dots. The machine chooses its
  hostname at its first enrollment. Thus do not use a rule with only `hostnames` and `allow`.
- `cidrs` matches the source address of the call. Behind a load balancer, this is the address
  in the PROXY header (see "PROXY protocol"). If `server.trusted-proxies` contains a network
  that other clients can send from, these clients can send a false address. Keep the list
  as small as possible.
- `keys` matches the enrollment key of the last enrollment with a key. The key must still
  exist. The expiry date applies only to new enrollments.
- For an enrollment, only the rules without `names` apply. `deny` refuses the machine. `manual`
  keeps it pending.
- `manual` for a DNS name means that an administrator decides. Until then, the client gets no
  certificate for that name and asks again at each reconcile.

### Wildcard names

A machine can ask for a wildcard name, for example `*.example.com`. These limits apply:

- `*` must be the full first label. The server refuses `w*.example.com` and `a.*.example.com`.
- A wildcard certificate is valid for one label only. `*.example.com` is valid for
  `a.example.com`, but not for `a.b.example.com` and not for `example.com`. For a deeper level,
  ask for `*.b.example.com`, or ask for each name.
- A wildcard certificate is valid for each name that it covers. Thus the policy also applies
  each rule that matches one of these names, and the strictest action wins. If a rule denies
  `vault.example.com`, the machine also cannot get `*.example.com`.
- A rule that matches the wildcard itself (`*.example.com` or `**.example.com`) covers all its
  names. The rules after that rule do not apply. Put such a rule before a `deny` rule to allow
  the wildcard.
- A pattern with a partial glob, such as `web-*.example.com` or `?.example.com`, does not allow
  the wildcard, because the wildcard also covers other names.
- If the server gets its own certificate from the ACME CA, no machine can get the name of the
  server or a wildcard that covers it. The server and the machine share the certificate storage,
  so the machine would get the private key of the server.

An attacker can send a false hostname and a false source address. Only an enrollment
key and the decision of an administrator are strong signals.

## Administration

Administration goes through the admin API on the gRPC port. Each call needs an OIDC access
token with the scope `admin`. An ID token has no scope, so the server refuses it. The server
needs an OIDC configuration:

```yaml
server:
  oidc:
    issuer: https://login.microsoftonline.com/<tenant ID>/v2.0
    client-id: <client ID of intercert>
    audience: <client ID>           # The "aud" of the access tokens. The default is client-id.
    scope: admin                    # Each access token must have it. The default is "admin".
    role-claim: roles               # The default is "roles".
    admin-roles: [intercert.admin]  # Can decide.
    viewer-roles: [intercert.read]  # Can read.
```

For Entra ID, use app roles, not groups. Set `requestedAccessTokenVersion: 2` on the app
registration, or the issuer of the tokens does not match. Without `server.oidc`, the admin API
is off.

The `admin` commands do a device login at the first call and keep the token in
`~/.intercert/admin-token.json` (mode 0600). To log out, remove the file.

```yaml
admin:
  server: intercert.example.com:6300
  issuer: https://login.microsoftonline.com/<tenant ID>/v2.0
  client-id: <client ID with public client flows>
  scopes: [openid, profile, offline_access, api://<client ID>/admin]
```

```bash
intercert admin whoami                                    # the user and the role
intercert admin machines                                  # machines and their names
intercert admin approve <machine ID> web.example.com      # approve the machine and the name
intercert admin deny <machine ID> other.example.com       # deny only the name
intercert admin deny <machine ID>                         # deny the machine
intercert admin revoke <machine ID>                       # revoke the machine
intercert admin revoke <machine ID> --compromised         # also new keys for its names, and revoke the old certificates at the CA
intercert admin delete <machine ID>                       # delete a machine, it loses access
intercert admin certificates [--superseded]               # the certificates and the machines that have them
intercert admin audit                                     # the newest decisions
intercert admin check web.example.com [port]              # the server checks the host
intercert admin check web.example.com --machine <ID>      # the machine checks its check address
intercert admin renew web.example.com                     # renew the certificate now (escape hatch, one order for the CA)
intercert admin reconcile <machine ID>                    # make a machine ask for its certificates now, no ACME order
intercert admin resume web.example.com                    # end the wait after a failed order
intercert admin keys                                      # the enrollment keys
intercert admin key-create <name> [--expires 2027-06-30] [--max-uses 1]  # make a key, shown once
intercert admin key-delete <name>                         # delete a key
intercert admin policy                                    # the rules and the two defaults
intercert admin rule-add --action allow --key <name>      # add a rule at the end (see "Policy")
intercert admin rule-move <rule ID> up                    # move a rule up or down
intercert admin rule-delete <rule ID>                     # delete a rule
intercert admin policy-defaults --with-key manual --without-key manual
intercert admin settings                                  # the settings of the server
intercert admin settings-set --reconcile-interval 30m     # change a setting (see "Settings")
```

The machine ID is the hash of the key in `key.pem`. If the storage directory or the user of the
client changes, the machine enrolls again as a new machine. If a newer machine has the same
hostname and the same enrollment key, the server marks the old machine as `replaced`. This
applies only if the old machine is not online.

To remove a machine, delete it in the web UI or with `intercert admin delete`. A delete also
removes the names of the machine and the status of its certificates. A deleted machine, also one
that is online, loses access at once, as after a revoke: each call fails, and its renewal stream
ends. The machine keeps its identity certificate, so it cannot get access again before an
administrator removes the identity on the machine and the machine enrolls again. A revoked machine
stays until an administrator deletes it. Its record stops the machine from enrolling again with the
same key. After the delete, nothing stops it, and a policy rule can approve it.

A revoke or a deny of a machine applies on all replicas in not more than 30 seconds. A change of a
rule, a key or a name applies at the next request. Each decision goes to the
`admin_audit` table with the name and the subject of the user, in the same transaction.

### Settings

The database holds the settings that an administrator can change at run time. All replicas read
them. Use the Settings page of the web UI or `intercert admin settings-set`.

| Setting | Default | Description |
|---|---|---|
| Reconcile interval | `1h` | The time between two times that a client asks for each certificate. The limits are 5 minutes and 24 hours. |

A client gets the settings in the response of each ping, so a change reaches it within 10 minutes.
The reconcile is the second protection for a renewal that the client did not get as an event. The
client also reconciles at start and after each new renewal stream. A short interval gives a smaller
delay for a missed event, and more calls to the server. A client that cannot reach the server
keeps its last value. At start, the client waits and asks again with a backoff of up to 5 minutes,
and does not exit.

### Roles

Each admin call needs a role. The `viewer` role can read. The `admin` role can read and change.
A user with a role from `server.oidc.admin-roles` has the `admin` role, and a user with a role from
`viewer-roles` has the `viewer` role.

| Role | Calls |
|---|---|
| `viewer` | `ListMachines`, `GetMachine`, `ListAudit`, `GetPolicy`, `ListEnrollmentKeys`, `GetInsights`, `ListCertificates`, `CheckCertificate`, `GetSettings` |
| `admin` | All calls of `viewer`, and `ApproveMachine`, `DenyMachine`, `RevokeMachine`, `DeleteMachine`, `DecideNames`, `RenewCertificate`, `CreateEnrollmentKey`, `DeleteEnrollmentKey`, `CreatePolicyRule`, `UpdatePolicyRule`, `DeletePolicyRule`, `MovePolicyRule`, `SetPolicyDefaults`, `ClearAcmePause`, `UpdateSettings` |
| any token | `WhoAmI` |

### Audit of the administrators

Each change goes to the `admin_audit` table in the same transaction. `intercert admin audit` and
the Audit page of the web UI show it. An entry has the time, the actor, the action, the machine,
the DNS names and a detail. The server removes entries after `server.history-retention`.

| Action | Meaning |
|---|---|
| `approve_machine`, `deny_machine`, `revoke_machine` | An administrator decided a machine. |
| `delete_machine` | An administrator deleted a machine. The detail has its hostname. |
| `reconcile_machine` | An administrator made a machine ask for all of its certificates again. |
| `allow_names`, `deny_names` | An administrator decided DNS names of a machine. |
| `create_enrollment_key`, `delete_enrollment_key` | A key. The detail has the name of the key and its use limit, never the key. |
| `create_policy_rule`, `update_policy_rule`, `delete_policy_rule`, `move_policy_rule` | A rule. The detail tells the rule. |
| `set_policy_defaults` | The two defaults of the policy. |
| `update_settings` | The settings of the server. The detail has the new values. |
| `renew_certificate`, `renew_certificate_failed` | A forced renewal. The server writes it after the renewal, also for a failed one, because the CA counted the order. |
| `clear_acme_pause` | An administrator ended the wait after a failed order. |
| `replace_key`, `replace_key_failed` | The result for one name after a revoke as compromised: the new serial and the revoked old serial, or the reason of the failure. |

### Web UI

The server serves a web UI on the HTTP listener if `server.oidc.public-url` is set. These pages
are in the UI:

- **Machines** and the page of each machine, with its DNS names, its certificates and their states.
  The state of a machine that an administrator approved is `ready` in the UI and in the CLI. The
  API calls it `approved`.
- **Policy** and **Keys**: the rules, the two defaults and the enrollment keys.
- **Certificates**: the certificate of each name, with the machines that have it and the state on
  each machine (current, outdated or not reported). It also shows an order that runs now, a
  name that waits, and the error of the last order of the last 7 days if that order failed. The checkbox "Show superseded certificates" adds the older certificates. The
  history contains no private keys. CertMagic replaces the certificate of a name at each renewal.
  For a pending revocation, the server also keeps the old public certificate until the CA revokes it
  or it expires. The server keeps the data about each certificate (serial, validity, time
  of receipt, which machines still have it) in the history for `server.history-retention`
  (90 days by default).
- **Insights**: the certificates, the orders in progress, the rate limits and the names that wait.
- **Settings**: the settings that all machines get from the server.
- **Audit** and **Check**: the actions of the administrators, and the certificate check.

An admin can decide machines and names, change the policy, make keys, renew a certificate and end
a wait after a failed order. A viewer can only read and check.

```yaml
server:
  oidc:
    # ... as above
    public-url: https://intercert.example.com  # The redirect URL is <public-url>/callback.
    client-secret-file: /secrets/oidc-client-secret  # Optional. Without it, the UI uses PKCE only.
```

- The login uses the authorization code flow with PKCE. The role comes from the ID token.
- The session is a signed cookie for 8 hours. The key is in the database, so the session is
  valid on all replicas. A changed role applies at the next login.
- Each action and each login goes to the audit log on stdout with `event=ui`. The address
  comes from `X-Envoy-External-Address` (set by Envoy and Istio), or from the TCP peer. The
  address is only for the log. If the proxy is not Envoy, remove this header from the requests.
- The UI needs no JavaScript. A Content-Security-Policy allows scripts and styles only from
  the server. The CSS is a pinned copy of Bootstrap 5.3.9 with a small theme.

### Insights

The Insights page of the web UI shows the state of the certificates and of the ACME orders:

- The number of DNS names under management, and the certificates that expire in 7 and in 30 days.
- The certificates that expire first, and the failed orders of the last 7 days.
- The use of the rate limits of Let's Encrypt: new orders for the account, certificates for a
  registered domain, certificates for the same name, and failed orders for a name.
- The orders that run now. The server also logs the start and the end of each order
  (`started an ACME order`, `the ACME order finished and the server has the certificate`, `the ACME order failed`).
  An order for a new name can need minutes, because the server waits for the DNS-01 record.
- The names that wait after a failed order (see "Failed orders").

The CA does not tell how much of a limit is left. The server counts its own orders in the
database, so the numbers are an estimate. Orders of other ACME clients on the same account or
domain are not in the count. The server uses the same count to refuse a new order or a forced
renewal that would break a limit. The same numbers are in the metrics (see
[docs/monitoring.md](docs/monitoring.md)).

#### Failed orders

A failed ACME order makes the server wait before it orders the same name again. The first wait
is 10 minutes, and each new failure doubles it, up to 32 hours. cert-manager does the same, with
1 hour to 32 hours. A success ends the wait. All replicas share it, because it is in the database.

If the CA gives a time, the wait lasts at least until then, but not more than 8 days. An example
is "retry after 2026-12-20 07:12:38 UTC" in a rate limit error.

- CertMagic asks the server before each new order and each renewal (the `cert_obtaining` event).
  During a wait the server stops the order, so no order reaches the CA. This also holds for the
  automatic renewals.
- A machine that asks for a name that waits gets `ResourceExhausted` with the time. A forced
  renewal gets the same error.
- The Insights page shows each wait, with the number of failures and the last error. An
  administrator can end a wait with "Try now" or with `intercert admin resume <DNS name>`. The
  audit has an entry for this.
- The count of the limits uses only the orders that the CA saw: a success, or a failure with an
  ACME problem. A failure that never reached the CA, for example an error of the DNS provider,
  does not use a limit. Old orders leave the count with time, so the count follows the limits of
  the CA.

### Force a renewal

**Renew now** on the page of a machine, and `intercert admin renew <DNS name>`, renew a
certificate at once, also if it is not near its expiry. Use it after a change that makes the
old certificate wrong, for example a lost key. The admin role is necessary.

- The name must have a certificate in storage.
- The server renews with the ACME CA and the DNS-01 challenge. This can take some minutes.
- CertMagic sends the renewal event, so each machine that has the name gets the new certificate
  through its renewal stream.
- The ACME CA counts each renewal against its rate limits. A name can have one forced renewal
  each hour. All replicas share this limit, and a failed renewal does not start the wait. The
  server also refuses a renewal that would break a rate limit of the CA.
- The audit log has an entry for each try, also for a failed renewal.

### Certificate check

The Check page and `intercert admin check` make sure that a host shows the certificate that
intercert has now. This is the server check. See "Certificate checks" for the other two checks. The server connects to the host with TLS (port 443 by default). Then it
compares the leaf certificate of the host with the certificate in storage. The result shows the
serial, the SHA-256 fingerprint and the validity of both certificates.

- The fingerprint has the format of `openssl x509 -noout -fingerprint -sha256`.
- If the host shows an older serial, the machine did not install the renewal.
- The server connects only to a name that has its own certificate in storage. A wildcard in
  storage does not let the server connect to the names under it. Use `--machine` for those.
- If the server cannot connect, the result shows only "cannot connect to" and the address. The
  log of the server has the full error.
- If the server cannot reach the host, use the machine (Check now on the page of the machine, or
  `--machine`). See "Certificate status". This is the usual case in a locked-down network, for
  example with outbound rules in Istio, where the server can connect only to the ACME CA, the
  DNS provider and the OIDC issuer.
- If the host shows another certificate, or the check cannot connect, the CLI command fails.

**Break-glass.** If the OIDC provider is not available, change the state in the database:

```sql
UPDATE machines SET state = 'revoked' WHERE id = '<machine ID>';
INSERT INTO admin_audit (actor, admin_action, machine_id) VALUES ('<your name> (SQL)', 'revoke_machine', '<machine ID>');
```

## Deployment

- [docs/security.md](docs/security.md) is for the security review: the data that intercert holds,
  the threat model, the hardening checklist and the known limits.
- [docs/deployment.md](docs/deployment.md) tells what each platform must supply: Postgres, the
  ports, the load balancer, the PROXY header and the reverse proxy of the web UI.
- [hack/deploy/compose](hack/deploy/compose) starts the server and Postgres with Docker Compose.
- [hack/deploy/skiperator](hack/deploy/skiperator) is an example for Kubernetes with
  [Skiperator](https://github.com/kartverket/skiperator) and Istio. Skiperator is not necessary.
- [docs/ansible.md](docs/ansible.md) installs the client on Linux and Windows with Ansible.
- [docs/webservers.md](docs/webservers.md) configures the client for nginx, Apache and HAProxy, with a
  reload that keeps the connections.
- [docs/jvm.md](docs/jvm.md): PEM files for Spring Boot, and the pkcs12 output as a Java keystore for Ktor and Tomcat, and
  how each server gets a renewal.
- [docs/windows.md](docs/windows.md) installs the client with the MSI
  (`msiexec /i intercert-client.msi /qn SERVER=host:port ENROLLMENT_KEY_FILE=...`) and runs it as a Windows
  service, with IIS as the example.
- [docs/migration.md](docs/migration.md) moves a site from a manual certificate to intercert, with a
  shadow mode and a rollback.
- [docs/systemd.md](docs/systemd.md) installs the client from a `.deb` or `.rpm` package and runs it with systemd.
- [docs/monitoring.md](docs/monitoring.md) lists the metrics, and [hack/deploy/prometheus/alerts.yaml](hack/deploy/prometheus/alerts.yaml) has the alert rules.
- [docs/configuration.md](docs/configuration.md) gives all configuration keys.

### Deployment diagram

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
