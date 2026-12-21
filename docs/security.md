# Security

This page is for the security reviewer and the owner of the risk. It tells what intercert holds,
how it protects these items, and the limits of the protection. Each statement refers to the code
as it is now. The README and the other files in `docs/` give the details of the operation.

## 1. Summary

intercert gets TLS certificates from an ACME CA (Let's Encrypt, or a commercial CA) for machines
that the CA cannot reach. The server proves control of each DNS name with a DNS-01 challenge
through the API of the DNS provider. The server then sends the certificate **and its private key**
to each machine that the policy allows, over gRPC with TLS 1.3 and client certificates. Thus the
server holds the private key of each certificate that it manages, the ACME account key, the
identity CA and the credentials of the DNS provider. The server encrypts these values in Postgres
with AES-256-GCM, with a key that it reads from a file. A new database approves nothing: each
machine and each DNS name needs an enrollment key with a rule, or the decision of an
administrator. The main residual risk is a compromise of a server replica, or of the database
together with the encryption key. Such a compromise gives all private keys and the DNS
credentials.

## 2. Architecture and trust boundaries

| Component | Trust |
|---|---|
| Server replicas (`intercert serve`) | Trusted. They hold all secrets in memory. Many replicas share one database. |
| Postgres | Trusted for availability and integrity. It holds the secrets as ciphertext only. |
| ACME CA | External. It sees the CSRs and the DNS names. |
| DNS provider API | External. The server writes the TXT records of the DNS-01 challenge. |
| OIDC provider (for example Entra ID) | Trusted for the identity and the roles of the administrators. |
| Machines (`intercert client`) | Trusted only for the names that the policy allows for each machine. |
| Administrators | Authenticated with OIDC. Two roles: `viewer` and `admin`. |

Each network connection:

| From | To | Port and protocol | Authentication | Data |
|---|---|---|---|---|
| Machine | Server | 6300/TCP, gRPC, TLS 1.3 | Server: its certificate. Machine: a client certificate from the identity CA. Enrollment: an enrollment key, or none. | Machine to server: CSR of the identity, hostname, DNS names, status reports. Server to machine: certificates, private keys, identity certificate, events. |
| Load balancer | Server | 6300/TCP, PROXY v2 header before TLS | Source address in `server.trusted-proxies` | The address of the machine. |
| Admin CLI | Server | 6300/TCP, gRPC, TLS 1.3 | OIDC access token with the configured scope | Admin requests. A new enrollment key, one time. |
| Browser | Reverse proxy, then server | 443, then 6301/TCP HTTP | OIDC code flow with PKCE, then a signed session cookie | The pages of the UI. A new enrollment key, one time. |
| Admin CLI | OIDC provider | 443 | Device login | Access and refresh tokens. |
| Server | OIDC provider | 443 | Client secret from a file, or PKCE only | Discovery, signing keys, code exchange. |
| Server | Postgres | 5432 | Password (`PGPASSWORD`, `PGPASSFILE` or the URL). TLS as `sslmode` in the URL sets it. | All state. |
| Server | ACME CA | 443 | ACME account key. External Account Binding for a commercial CA. | Orders, CSRs, certificates. |
| Server | DNS provider API | 443 | API token, or the role of the platform | TXT records of the DNS-01 challenge. |
| Server | Slack (`hooks.slack.com`), only if `server.slack-webhook-url-file` is set | 443 | The webhook URL is the credential. | The DNS names, the machine hostnames, the first 12 characters of the machine IDs, enrollment key names, and the error text of a failed ACME order. Never a key, a certificate or a full ID. |
| Server | Authoritative nameservers | 53, or 443 to a DNS over HTTPS resolver | None | Queries for the TXT records. |
| Server | Host of a server check | The port that the administrator gives (default 443) | None, TLS handshake only | The certificate that the host shows. |
| Machine | Its own `check` address | From the local configuration | None, TLS handshake only | The certificate that the address shows. |
| Prometheus | Server 6302 `/metrics` (`server.metrics-addr`), client `client.metrics-addr` | HTTP | None. The platform must limit who can reach the port. | Metrics. The labels contain DNS names. |

[docs/deployment.md](deployment.md) gives the ports and the outbound access that the server needs.

## 3. Data that intercert holds

| Data | Where | Protection at rest | Who can read it |
|---|---|---|---|
| Private keys of the certificates (ECDSA P-384) | Postgres, `certmagic_data` | AES-256-GCM. The storage key of the row is the associated data, so a value moved to another row does not decrypt. | The replicas. A person with the database and the encryption key. |
| Private keys on the machines | Output files, or `LocalMachine` store on Windows | File mode `0600` by default. The client refuses a mode that gives access to other users. On Windows, the file gets the access list of its directory. The store import does not set the exportable flag. | The user of the client and the users or groups that the configuration gives. |
| ACME account key | Postgres, `certmagic_data` | AES-256-GCM | The replicas. |
| Identity CA key | Postgres, `certmagic_data`, or a file (`server.identity-ca-key-file`) | AES-256-GCM, or the file protection of the platform | The replicas. |
| Session key of the web UI (HMAC) | Postgres, `certmagic_data` | AES-256-GCM | The replicas. |
| Encryption key | A file (`server.encryption-key-file`) | The protection of the platform, for example a Secret mounted with mode `0400` | The replicas. |
| Identity key of a machine | `<storage>/identity/key.pem` | Directory `0700`, file `0600`. On Windows a protected access list: SYSTEM, Administrators, owner. | The user of the client. The key never leaves the machine. |
| Enrollment keys | Postgres, `enrollment_keys`, and a file on the machine | The database has the SHA-256 hash only. The key has 256 random bits. | The administrator sees the key one time. |
| DNS provider credentials | The environment of the server, a file (`GOOGLE_APPLICATION_CREDENTIALS`), or the role of the platform | The platform | The replicas. |
| OIDC client secret, database password | A file (`server.oidc.client-secret-file`), `PGPASSWORD` or `PGPASSFILE` | The platform | The replicas. |
| Slack webhook URL | A file (`server.slack-webhook-url-file`). Never a flag value. The server never logs it, and removes it from error text. | The platform | The replicas. Whoever has the URL can post to the channel. |
| EAB MAC key (commercial CA) | A file (`server.eab-mac-key-file`). Never a flag value. | The platform | The replicas. |
| OIDC tokens of an administrator | `~/.intercert/admin-token.json` on the laptop | File mode `0600`. It has a refresh token if the scopes contain `offline_access`. | The user. To log out, remove the file. |
| Admin audit | Postgres, `admin_audit` | None apart from the database | Viewers, admins, database administrators. |
| Audit of machine calls | Log lines on stdout with `log_type=audit` | The log platform | The log platform. |
| Certificate history | Postgres, `certificate_history` | None. It has data only (serial, validity, fingerprint), no certificate and no key. | Viewers, admins. |
| Machines, names, addresses, policy | Postgres | None | Viewers, admins. |

## 4. Why the server holds the private keys

The server gets the key pair and sends the private key to the machine. This is a design decision.
The machines do not send a CSR for their certificates. These are the reasons:

- **One name on many machines.** A web farm, an IIS cluster or a JVM cluster uses one name on many
  machines. Each machine gets the same certificate and key. One order serves all machines, so the
  rate limits of the CA apply one time for each name.
- **DNS credentials stay on the server.** Only the server has access to the DNS provider. A
  machine needs no DNS credentials, no ACME client and no access to the internet.
- **One place for the limits of the CA.** The server counts the orders of all replicas in
  Postgres. The server uses the same lock to admit an order and to record its result.
  A failed order pauses the name on all replicas.
- **Formats.** IIS, the Windows store and Java need the key and the chain together (PKCS #12 or
  the store). The client writes all formats from one bundle.
- **One inventory.** The server knows each certificate and each machine that has it. The
  machines report the certificate that they serve.

These controls limit the risk:

- The server encrypts each stored value with AES-256-GCM. The key is in a file, not in the
  database.
- The private key goes to a machine only over TLS 1.3 with a client certificate. The key exchange
  is P-384, with the hybrid `SecP384r1MLKEM1024` first.
- Each path that gives a certificate or an event to a machine calls `policy.authorize`. A machine
  gets only the names that the policy allows for it now.
- No machine can get the name of the server, or a wildcard that covers it, if the server gets its
  own certificate from the CA.
- Each renewal makes a new key. A forced renewal (`intercert admin renew`) replaces the key of a
  name at once.
- The audit events contain no keys, CSRs or certificates.

## 5. Identity and access

### Machines

- The gRPC listener accepts only TLS 1.3. A client certificate is optional in the handshake, so
  that enrollment works without one. The authenticator requires a verified client certificate for
  each other method (`pkg/server/auth.go`).
- The public methods are the gRPC health service, `Enroll` and `GetEnrollment`. Nothing else
  works without a client certificate.
- The machine ID is the SHA-256 of the public key (SPKI) of the client certificate. The server
  finds the machine in the database at each call. Only an `approved` machine can call. A replica
  keeps the state of a machine for up to 30 seconds.
- The identity certificate is valid for 30 days by default (`server.identity-lifetime`). The
  client renews it at 2/3 of its lifetime. A machine that is not approved cannot renew it.
- The server makes the identity CA (ECDSA P-384, 10 years) at the first start, or loads it from
  files.

### Enrollment

- An administrator makes an enrollment key in the UI or with `intercert admin key-create`. The
  server shows the key one time and keeps only the hash. The page that shows the key sends
  `Cache-Control: no-store`.
- A key name cannot be used again while a machine still has it. If an administrator deletes a key
  and makes a new key with the same name, the server refuses it (`FailedPrecondition`) until the
  machine is deleted or the name is different.
- A key can have an expiry time and a use limit. A key with the use limit 1 works one time. The
  limit counts each new machine. The check and the count are in the transaction of the
  enrollment, so two replicas cannot both use the last use.
- A key alone approves nothing. A rule that matches the key must allow the machine.
- A refused key always gives the same error to the caller. The server log tells the reason.
- At most 1000 machines can be pending. The hostname is fixed at the first enrollment.

### Policy

1. The domain allowlist (`server.domains`) applies first. The server denies each other name.
2. The rules in the database apply in order. The first rule that matches decides. A rule can
   match names, hostnames, source networks and enrollment keys.
3. If no rule matches, the defaults decide. Both defaults are `manual` in a new database.

Before it returns a private key, the server reads the machine from Postgres and applies the
current policy again. This also applies when the certificate was already in storage.

A `manual` decision gives `FailedPrecondition` until an administrator decides. A `deny` gives
`PermissionDenied`. The client does not retry these codes. Hostnames and source addresses are
weak signals, because a machine sends its own hostname. The README ("Policy") gives the rules for
wildcards.

The server also limits each machine: 100 pending names, 10 new names in one hour for all
replicas, 4 renewal streams.

### Administrators

- Each admin method needs an OIDC access token. The server makes sure that the signature, the
  issuer, the audience, the expiry and the scope are valid (`server.oidc.scope`, default `admin`). An ID token has
  no scope, so the server refuses it.
- The role comes from a claim (`server.oidc.role-claim`). `admin-roles` give the `admin` role,
  `viewer-roles` give the `viewer` role. Each admin method calls `require` with its role first.
- A client certificate never authorizes an admin method. A token never authorizes a machine
  method.
- If `server.oidc.issuer` is not set, the admin API and the UI are off.

### Web UI

- The login uses the authorization code flow with PKCE, a state and a nonce. The role comes from
  the ID token.
- The session is a cookie with an HMAC-SHA256 signature, for 8 hours. The cookie is `HttpOnly`,
  `SameSite=Lax`, and `Secure` if the public URL is `https`.
- The UI protects each page with a session against cross-origin requests
  (`http.CrossOriginProtection`).
- Each page sends a Content-Security-Policy that allows scripts, styles and forms only from the
  server, and `frame-ancestors 'none'`. The UI loads nothing from another origin. The CSS is an
  embedded copy of Bootstrap with a fixed hash.
- The UI calls the methods of `AdminService` in the process, so the UI and the CLI have one
  authorization path.

## 6. Audit

There are two audit records:

| Record | Contents | Where |
|---|---|---|
| Calls from machines and admin calls on gRPC | One event for each call, also a refused call. Method, address, status code, machine ID, actor, hostname, DNS names (at most 10), state, error, duration. Health checks and `Ping` get no event. | Log lines on stdout with `log_type=audit`. UI logins and actions have `event=ui`. |
| Decisions of administrators | Time, actor (name and subject from the token), action, machine, DNS names, detail. | Postgres, `admin_audit`. |

- Each decision writes its `admin_audit` entry in the same transaction as the change.
  `RenewCertificate` and `ReconcileMachine` write their entry after the action. A forced renewal
  writes an entry also when it fails, because the CA counted the order.
- The audit never contains a private key, an enrollment key, a CSR, a certificate or a token. For
  an enrollment key, the entry has the name of the key only.
- Read the decisions with `intercert admin audit` or on the Audit page of the UI. The README lists
  all actions ("Audit of the administrators").
- The server removes `admin_audit` rows after `server.history-retention` (default 90 days, at
  least 7 days). Send the stdout log to a SIEM if you must keep the audit for longer.

## 7. Threat model

| Threat | Mitigation | Residual risk |
|---|---|---|
| A machine is stolen | Revoke the machine as compromised. All replicas refuse it at once. The server gets a new key for each known name of the machine and revokes the old certificates at the CA. It also tries again each revoke of these names that did not finish. | Older certificates without a pending revocation stay valid until expiry. The server can miss a name that the machine never reported. |
| A machine is compromised | The machine has only the names that the policy allows for it. Per-machine limits stop a flood of new names. | The attacker has the private keys of these names. Other machines with the same name share the key. Names have no owner, so a rule that allows a pattern allows each name under it. |
| An enrollment key is stolen | The server keeps only the hash. A key can expire at a given time and can have a use limit, for example one use. A rule can limit a key to names and source networks. Delete the key to stop new enrollments. The machines that used the key keep its name, so their decisions do not change. The server does not make a new key with that name while a machine has it. | Until the delete, the key can enroll machines up to its limit. If a rule with `allow` matches the key, these machines get the names of the rule at once. |
| A malicious administrator | Each decision is in `admin_audit` and in the stdout log, with the subject from the token. A trigger refuses each change of an `admin_audit` entry. | One `admin` can make a key, add a rule and approve a machine alone. There is no second approval. A database administrator can remove the trigger or delete entries. |
| A server replica or pod is compromised | Non-root image, read-only root filesystem, egress rules of the platform. | The attacker has the encryption key, the database password, the DNS credentials and so all private keys. This is the main residual risk. |
| A database dump is stolen | Each secret is AES-256-GCM ciphertext. The encryption key is not in the database. Enrollment keys are hashes of 256 random bits. | Hostnames, addresses, DNS names, the policy and the audit are plaintext. |
| The encryption key file is stolen | The key alone has no data. Rotate the key (section 9). | With a database backup from before the rotation, the attacker has the private keys of that time. |
| The DNS provider credentials are stolen | They stay on the server. Machines never get them. | The attacker can get certificates for each name in the zones of the token, from each CA. Use a token with the smallest scope that the provider allows. |
| A network attacker | TLS 1.3 with client certificates. The client makes sure that the server certificate chains to the system roots or to `client.server-ca-file`. The server accepts a PROXY header only from `server.trusted-proxies`. | A host in a trusted network can send a false source address. The address is only for the `cidrs` rules and the log. |
| Server-side request forgery through `CheckCertificate` | The server connects only to a name that has its own certificate in storage. A failed connection shows a general message. | A viewer can make the server connect to each port of such a name. Outbound rules of the platform must limit this. |
| The CA is down, or a rate limit applies | The server renews at about 1/3 of the lifetime left. A failed order pauses the name, from 10 minutes up to 32 hours. The server counts the orders against the limits. It also counts the orders that run now, and the replicas share the count. | A long outage of the CA can let certificates expire. Orders of other ACME clients on the same account are not in the count. |
| The server is down | The machines keep their files and keep serving. The client never removes an output. | No renewal and no new name until the server comes back (see section 8). |
| A hook is abused | Hooks come only from the local configuration file, never from the server. The client refuses a configuration file that another user can change. The client runs a hook without a shell. The systemd unit runs the client as the user `intercert`, and polkit lets it reload only web server units. | On Windows the client makes sure of the owner of the file only, not of its access list. A user with write access to the file can run commands as LocalSystem. |
| An enrollment flood | `Enroll` is public. At most 1000 machines can be pending. | A flood can fill the pending list, and then a new machine without an `allow` rule cannot enroll. |

## 8. Availability

| Failure | Effect |
|---|---|
| All replicas are down | The machines keep their certificates and keys. The clients retry with a delay that doubles from 1 second to 1 hour. No renewal occurs. |
| Postgres is down | Requests fail with `Unavailable` and `/readyz` gives 503. No renewal and no new certificate. |
| The CA is down | Orders fail and the name pauses. The certificates in use stay valid. |
| The DNS provider is down | Orders fail and the name pauses. Such a failure does not count against the limits of the CA. |
| The OIDC provider is down | Administrators cannot log in. Machines are not affected. Use the break-glass SQL in the README to revoke a machine. |

CertMagic renews a certificate when about 1/3 of its lifetime is left (`DefaultRenewalWindowRatio`
in CertMagic v0.25.6), or in the window that the CA gives with ARI. This time left is the margin for
an outage of the server, the database, the CA or the DNS provider:

| Lifetime | Renewal starts with this time left, the longest outage without an expiry |
|---|---|
| 90 days (Let's Encrypt until 10 February 2027) | about 30 days |
| 100 days (CA/Browser Forum limit from 15 March 2027) | about 33 days |
| 64 days (Let's Encrypt from 10 February 2027) | about 21 days |
| 47 days (CA/Browser Forum limit from 15 March 2029) | about 16 days |
| 45 days (Let's Encrypt from 16 February 2028) | about 15 days |

The CA/Browser Forum limits come from ballot SC-081. The same ballot reduces the time that a CA can
reuse a domain validation to 10 days from 15 March 2029. The Let's Encrypt dates come from its page
"Upcoming Features".

The server stops the renewal of a name that no approved machine reported in 7 days. If such a
machine comes back, its request makes the server manage the name again. The alert rules in
[hack/deploy/prometheus/alerts.yaml](../hack/deploy/prometheus/alerts.yaml) cover the expiry of the
certificates. [docs/deployment.md](deployment.md) ("What happens when something fails") gives more
cases.

## 9. Operations for security

### Secrets to supply

| Secret | How |
|---|---|
| Encryption key | File, `server.encryption-key-file`. Make it with `openssl rand -base64 32`. During a rotation, also `server.previous-encryption-key-file`. |
| Database password | `PGPASSWORD`, `PGPASSFILE`, or the URL. |
| DNS provider credentials | Environment (`DO_AUTH_TOKEN`, `AWS_*`), a file (`GOOGLE_APPLICATION_CREDENTIALS`), or the role of the platform (IRSA, Workload Identity). |
| OIDC client secret | File, `server.oidc.client-secret-file`. Optional, the UI uses PKCE. |
| Slack webhook URL | File, `server.slack-webhook-url-file`. Optional. To rotate it, make a new webhook in Slack, replace the file and restart the replicas. |
| Server certificate | Files (`server.tls-cert-file`, `server.tls-key-file`), which the server reads again each minute. Or CertMagic with `server.hostname`. |
| Identity CA | Optional files. Without them, the server makes the CA in the database. |
| EAB key of a commercial CA | `server.eab-key-id`, and the MAC key in the file `server.eab-mac-key-file`. |
| Enrollment key on a machine | File, `client.enrollment-key-file`. The client reads it only to enroll. |

### Rotation that is possible now

- **Certificate keys:** each renewal makes a new key. `intercert admin renew <name>` does it now,
  one time each hour for each name.
- **Identity certificates:** the clients renew them automatically.
- **Enrollment keys:** make a new key, change the rules, then delete the old key.
- **Encryption key:** see the procedure below.
- **Server certificate from files:** replace the files. The server loads them in one minute.
- **DNS credentials, database password, OIDC client secret:** replace the value and restart the
  replicas.
- The identity CA and the session key of the UI have no rotation (see section 11).

To rotate the encryption key:

1. Make a new key: `openssl rand -base64 32 > new.key`.
2. Set `server.encryption-key-file` to the new key. Set `server.previous-encryption-key-file` to
   the old key.
3. Deploy all replicas with this configuration. Each replica can then read values of both keys.
4. Run `intercert serve rotate-encryption-key` with the same configuration. The command encrypts
   each value again with the new key, in one transaction. It tells how many values it changed.
5. If the command gives an error, a value decrypts with neither key. The command changes nothing.
   Make sure that the two key files are correct, then run the command again.
6. Remove `server.previous-encryption-key-file` from the configuration and deploy again.
7. Keep the old key until the database backups that use it expire.

The replicas can run during the rotation. If you run the command again, it changes only the values
that do not use the new key.

### Backup and restore

1. Back up Postgres. It has all state.
2. Keep a backup of the encryption key apart from the database backup.
3. Restore both together. If the identity CA is in the database and the key is wrong, the server
   cannot decrypt the CA and does not start. Without the key, all values in `certmagic_data` are
   lost.

### Revoke a machine

1. Revoke the machine in the UI, or run `intercert admin revoke <machine ID>`. All replicas refuse
   the machine at once and end its renewal streams. If a replica does not get the notification,
   the revoke takes effect there in 30 seconds.
2. If the machine or its keys can be in the hands of an attacker, use **Revoke as compromised** in
   the UI, or add `--compromised`. Then, for each name of the machine that has a certificate:
   - The server gets a new key and a new certificate. The other machines with the name get them.
   - After the renewal works, the server revokes the old certificate at the CA with the reason
     keyCompromise.
   - If the renewal fails, the old certificate stays valid. A failed attempt removes only its
     own pending record. Other attempts can still revoke the old certificate.
   - If the renewal works but the revoke fails, the audit entry `replace_key_failed` names the
     serial that is still valid at the CA ("cannot revoke the old serial ..."). The server keeps
     this certificate (the public part only) in the database. Revoke the machine as compromised
     again: before it renews, the server revokes the outstanding serial, and the next audit entry
     says "revoked the earlier serial ...". The server removes the record when the CA revoked the
     certificate or the certificate has expired.
   - A new revoke as compromised does not renew a name again if the server got a certificate for
     it after the first revoke. It only revokes the outstanding serials. If the success event is
     missing (the write of the event failed, or `server.history-retention` removed it), the retry
     renews and revokes again. This also revokes the good replacement. This is acceptable, because
     the machines then get one more new certificate. The server does not revoke a certificate that
     storage holds now, also if its row is pending. Before each renewal, the server records the
     old certificate, so that a stop between the renewal and the revoke does not lose it. The alert
     `IntercertPendingRevocations` shows a serial that stays valid for more than one hour.
3. The names of a machine are the names that it reported, the names that an administrator
   allowed for it and the names that it ordered. The renewals continue after the command returns.
   If the server stops, it does not start the remaining renewals. It writes `replace_key_failed`
   with the detail "the server stopped before the key replacement" for each of them.
   A renewal in progress stops and gets `replace_key_failed`, if the process lives long enough to write it.
   If the process is killed, the name in progress has no entry. Read `replace_key` for each name,
   and revoke again if one is missing.
4. Read the result in the audit: `replace_key` or `replace_key_failed` with the reason, one entry
   for each name. If a name failed, revoke the machine as compromised again.
5. The limits of the CA and the limit of one forced renewal of a name each hour apply. The limit of
   one renewal each hour does not stop the revoke of an outstanding serial.
   A revoked or deleted machine gets no key from a request that was in progress.
6. If the OIDC provider is not available, use the break-glass SQL in the README ("Certificate
   check"). The break-glass SQL does not renew or revoke certificates.

## 10. Hardening checklist for Kubernetes

[hack/deploy/skiperator](../hack/deploy/skiperator) is an example of these items.

- Run the image as is. It runs as `nobody`, and the server writes no files, so use a read-only
  root filesystem.
- Mount the encryption key, the OIDC client secret and the EAB MAC key as files with mode `0400`.
- Allow egress only to Postgres, the ACME CA, the DNS provider API, the OIDC issuer and port 53 of
  the authoritative nameservers (or the DNS over HTTPS resolver).
- Allow ingress to port 6300 only from the load balancer.
- Use a TCP or TLS passthrough load balancer for port 6300. TLS must end in the server.
- Set `server.trusted-proxies` to the networks of the load balancers only.
- Remove port 6300 from a service mesh sidecar if the load balancer sends a PROXY header.
- Expose only the UI of port 6301, through a reverse proxy with TLS.
- Allow ingress to port 6302 (`/metrics`) only from Prometheus. Do not expose it.
- If the reverse proxy is not Envoy, remove the header `X-Envoy-External-Address`.
- Use `sslmode=verify-full` in `server.database-url`. If the connection is not verified and the
  host is not local, the server logs a warning at start. In a service mesh with mTLS, for example
  Istio, a plain `sslmode` is normal.
- Give intercert its own database and its own database role.
- Use app roles for `admin-roles` and `viewer-roles`. Give `admin` to few people.
- Give the DNS token access only to the zones in the domain allowlist, if the provider allows it.
- Keep the domain allowlist as small as possible.
- Send the stdout audit log to a SIEM.
- Put the Prometheus alert rules in place.

## 11. Known limits and open issues

- **Older certificates.** A compromised revoke covers the current certificate and any pending
  revocations for that name. Other older certificates on the machine stay valid until they expire.
- **No rotation of the identity CA.** The server trusts one identity CA. A new CA makes all
  machines enroll again. The generated CA is valid for 10 years.
- **No rotation of the UI session key**, and no revocation of a session. A logout removes the
  cookie from the browser only. A copied cookie stays valid for up to 8 hours. A changed role
  applies at the next login.
- **No two-person rule.** One administrator can make a key, allow it and approve machines.
- **The audit table is not tamper-proof.** A trigger refuses a change of an entry, but the server
  role can delete entries, and a database administrator can remove the trigger. Retention removes
  old rows. The stdout log in a SIEM is the copy that you can protect.
- **Machine calls are not in the database audit.** They are only in the stdout log.
- **The database role needs DDL rights.** Each replica applies the migrations at start, so the
  role must own the schema.
- **TLS to Postgres is not enforced.** The `sslmode` of the URL decides. The server only logs a
  warning.
- **Port 6301 has no TLS.** The platform must protect it.
- **Port 6302 has no TLS and no authentication.** `/metrics` shows the DNS names and the machine
  states. The platform must limit who can reach the port.
- **The PROXY header has no protection.** Each host in `server.trusted-proxies` can set the source
  address.
- **On Windows, the client makes sure of the owner of its configuration file only.** It does not
  read the access list. The file controls the hooks.
- **On Windows, the `mode` of an output has no effect.** The output file gets the access list of
  its directory.
- **No HSM or KMS.** The keys are in memory of the replicas and in the database as ciphertext.
- **Upstream issues** (see AGENTS.md, "Upstream issues"):
  - certmagic#205: the storage locks have no fencing tokens. A replica that pauses after its lease
    ends can write at the same time as another replica.
  - certmagic#427: the propagation check can pass when only one nameserver has the record. Set
    `server.dns-propagation-delay`.
  - certmagic#417: ARI can renew again and again. Watch the renewal count in the metrics.
  - certmagic#420: concurrent requests without an email make a wrong account. `--email` is
    required.
