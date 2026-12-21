# AGENTS.md

This file gives instructions to coding agents and to humans who work on intercert.

Update this file in the same commit as each change that adds a convention, a command, a package
or a configuration key.

## What intercert does

intercert gets ACME certificates (Let's Encrypt) for machines that cannot answer HTTP-01 or
TLS-ALPN-01 challenges.

- The **server** gets each certificate with a DNS-01 challenge through CertMagic.
- The server sends the certificate and its private key to **clients** over gRPC.
- Clients write the certificates to disk and get renewal events from the server.

## Layout

| Path | Contents |
|---|---|
| `main.go`, `cmd/` | Cobra commands: `serve`, `serve rotate-encryption-key`, `client`, `admin` (the admin API with a device login: machines, keys, policy, renew, audit), `version`. Viper reads the configuration from `--config` or `~/.intercert/config.yaml`. `client --service` runs under the Windows service control manager. |
| `proto/api/v1alpha1/` | API definition, one file for each service: `issuer.proto`, `enrollment.proto`, `admin.proto`. `certificate.proto` has the messages that they share. Run `make proto` after a change (`buf` is necessary). |
| `pkg/api/v1alpha1/` | Generated code. Do not edit it by hand. |
| `pkg/server/` | Issuer service (CertMagic), policy (domain allowlist in the configuration, enrollment keys, rules and defaults in the database), enrollment service, distribution of renewal events, the audit, metrics (`metrics.go` for gRPC and the HTTP listener, `dbmetrics.go` for the metrics from the database) and auth interceptors, the admin API (`admin.go`, `admin_policy.go` for keys and rules, `admin_settings.go` for the settings, `insights.go` for the Insights page and the record of ACME orders), the HTTP listener (`/healthz`, `/readyz`) and the metrics listener (`/metrics`, `server.metrics-addr`), the PROXY v2 listener (`proxyproto.go`), the web UI (`ui.go`, `ui_policy.go`, templates and static files in `web/`), the server certificate sources (a certificate file that has expired is not used, and its expiry is a metric), the Slack notifier (`notify.go`). |
| `pkg/identity/` | Identity CA, `MachineID` (SHA-256 of the SPKI), enrollment keys and `TLSConfig`, which the server and the client share. |
| `pkg/tlscheck/` | `Presented` (the certificate that a TLS host shows) and `Info`. The certificate check of the server and of the client use it. |
| `pkg/store/storetest/` | `OpenDB(t)`: a migrated test database in its own schema, for tests outside `pkg/store`. `OpenDBURL(t)` also gives the URL. |
| `pkg/client/` | Client run loop, worker queue, renewal stream, reconcile, delivery to the outputs and the hooks. |
| `pkg/client/output/` | Output types (`pem`, `pem-bundle`, `pkcs12`, `windows-store`). To add a type, add a file with its `factory`, a line in `factories`, and a row in `TestOutputs`. |
| `pkg/store/` | Postgres: `Open` (pgx, embedded migrations under an advisory lock), `PostgresStorage`, the CertMagic storage (AES-256-GCM values, lease locks, a wake-up of the waiters on unlock), `Notify`/`Listen`, the claims of the Slack messages (`notifications.go`), the fan-out of renewals, unlocks and check requests to all replicas, the certificate status of the machines, the policy (`policy.go`), the ACME events, pauses and orders of the machines (`acme.go`), the forced-renewal claims (`renew.go`), the replaced certificates that the CA did not revoke yet (`revocations.go`), the settings (`settings.go`) and `Prune`. |
| `pkg/dnsprovider/` | DNS providers for libdns (DigitalOcean, Route 53, Google Cloud DNS). To add a provider, add a `case` in `New` and a constructor file. |
| `pkg/doh/` | `Proxy`: a DNS server on the loopback address that sends each query to a DNS over HTTPS resolver. If `server.dns-over-https` is set, `serve` starts it, and the ACME client and the DNS-01 solver of CertMagic use it. Do not route Postgres or OIDC through it. |
| `pkg/logging/` | `NewLogger(w, debug)` and the bridge from CertMagic (zap) to slog. |
| `hack/deploy/skiperator/`, `hack/deploy/compose/` | Example deployments: Skiperator and Istio, and Docker Compose with Postgres. Do not make Skiperator or Kubernetes a requirement. |
| `docs/configuration.md` | The configuration reference. Add each new key in the same commit. |
| `docs/deployment.md` | What each platform must supply: Postgres, the ports, the load balancer, the PROXY header. |
| `docs/ansible.md`, `docs/hooks/` | The Ansible role skeleton for the client, and hook examples (IIS, HAProxy, Tomcat). |
| `docs/webservers.md`, `docs/jvm.md`, `docs/windows.md`, `docs/systemd.md`, `docs/monitoring.md`, `docs/migration.md` | The client with nginx, Apache and HAProxy, the Java servers (PEM for Spring Boot, pkcs12 for Ktor and Tomcat), the client as a Windows service, the client from a package with systemd, and the metrics and alerts. The runbook to move a site from a manual certificate. |
| `docs/security.md` | The security review: the data that intercert holds, the trust boundaries, the threat model and the known limits. Update it in the same commit as a change to a control that it describes. |
| `hack/packaging/` | The systemd unit, the example configuration and the scripts of the `.deb` and `.rpm` packages of the client (`nfpms` in `.goreleaser.yml`, amd64 only, from the build `intercert-linux-amd64`). The unit runs the client as the user `intercert`, not as root. `polkit.rules` lets this user reload only web server units. The unit name and the paths must match `docs/ansible.md` and `docs/systemd.md`. The server has no package. |
| `hack/packaging/windows/` | The WiX v5 source of the client MSI (`intercert-client.wxs`) and `write-config.ps1`. The `msi` job in `ci.yml` builds the MSI, and `release.yml` attaches it to the release. The properties are `SERVER` (`host:port`, required on a first install), `ENROLLMENT_KEY_FILE` and `SERVER_CA_FILE`. The service name and the paths must match `docs/windows.md`. |
| `hack/test/pebble/` | Docker Compose file for Pebble (a test ACME CA) and its mock DNS server. `pkg/server/pebble_test.go` and `pkg/server/testdata/pebble.minica.pem` use it. |
| `hack/zabbix/`, `docs/zabbix.md` | The Zabbix 7.0 template for the client (an agent item `web.page.get` on the loopback metrics address) and its guide. `pkg/client/zabbix_test.go` makes sure that each metric name and label in the template exists. Update the template when you rename a client metric. |
| `hack/deploy/prometheus/alerts.yaml` | Alert rules. Add a rule when you add a metric that an administrator must watch. `alerts_test.yaml` has the promtool unit tests. Add a case when you add or change a rule. |
| `.github/workflows/ci.yml` | CI: vet (also for Windows), race tests, golangci-lint, buf lint, promtool on the alert rules, the Kubernetes check, cross-builds, and the end-to-end tests with Pebble. The release workflow runs it first. |
| `.goreleaser.yml`, `.github/workflows/release.yml` | Release on a `v*` tag, after CI passes: archives, images on ghcr.io for amd64 and arm64, cosign signatures and SBOMs. A prerelease does not move the `latest` image tag. Run `goreleaser release --snapshot --clean --skip=sign,sbom,publish` to make sure that a change works. |

`cmd/` owns the logger of the process and calls `slog.SetDefault`. All other packages get a
`*slog.Logger` as a parameter.

## Commands

```bash
go test -race ./...      # Run before each commit.
go vet ./...
golangci-lint run ./...  # Or `make lint`, which also runs buf lint.
buf lint                 # Run after a change to a .proto file.
promtool test rules hack/deploy/prometheus/alerts_test.yaml   # Run after a change to an alert rule.
make build               # Writes dist/intercert.
make proto               # Run after a change to a .proto file.
GOOS=windows go build ./... && GOOS=linux go build ./...   # Cross-build check.
INTERCERT_TEST_KEYTOOL=1 go test ./pkg/client/output/      # Runs keytool on the pkcs12 output. CI sets it.
```

Automated tests do not use a public ACME CA or a live DNS provider. `pkg/server/pebble_test.go` orders
certificates from Pebble with the DNS-01 challenge. It tests the real ACME flow through CertMagic, the
events that the server reads, the pause after a failed order, the problem types of the CA, the renewal
of a certificate that lives 45 seconds (the `tiny` profile), the one ACME account of all replicas and
the full path from the real client to the real server (`e2e_test.go`).
A second Pebble on port 14001 requires External Account Binding, as DigiCert does
(`TestPebbleExternalAccount`). The Pebble tests build their ACME issuer with `acmeTemplate`, as the
server does.
Pebble rejects 5 percent of the nonces, so the ACME client sends some requests again. Count a request
at the CA only if the CA accepted it. The tests skip if
`INTERCERT_TEST_PEBBLE` is empty. Pebble cannot test the rate limits or the ARI timing of Let's Encrypt.
Test those with the fake CA in `pkg/server/chaos_test.go`.

```bash
docker compose -f hack/test/pebble/compose.yaml up -d
INTERCERT_TEST_PEBBLE=1 go test -race -run Pebble ./pkg/server/
docker compose -f hack/test/pebble/compose.yaml down
```

Do not add testcontainers. The tests get their services from environment variables, and CI and
developers start the services in the same way.

The tests in `pkg/store` and the enrollment and policy tests in `pkg/server` need Postgres. If `INTERCERT_TEST_DATABASE_URL` is empty, they skip.
CI sets the variable. Each test uses its own schema.

```bash
docker run -d --rm -p 5432:5432 -e POSTGRES_PASSWORD=intercert postgres:18
export INTERCERT_TEST_DATABASE_URL='postgres://postgres:intercert@localhost:5432/postgres?sslmode=disable'
go test -race ./pkg/store/
```

## Go conventions

- **Go version.** Use the version in `go.mod` (1.27). Use the modern standard library:
  `slices`, `maps`, `sync.WaitGroup.Go`, `log/slog`, `testing/synctest`, range over int.
- **Idioms.** Write idiomatic Go:
  - Do not use a `Get` prefix on getters. Write `DialAddr()`, not `GetDialAddr()`.
    Generated protobuf getters are the exception.
  - Name the main entry point of a package `Run(ctx, …) error`. Name constructors `New…`.
  - Return errors. Do not call `os.Exit` or `log.Fatal` outside `cmd/` and `main.go`.
  - Wrap errors with `fmt.Errorf("verb object: %w", err)`. Error strings start with a
    lowercase letter and have no final period.
  - Doc comments start with the name of the item and are full sentences.
  - Accept interfaces and return concrete types. Do not add an interface that has only one
    implementation.
  - Use the standard library before a dependency. For example, use `os.UserHomeDir`, not a
    home-directory package.
- **Minimal code.** Use the simplest solution that works. Add a new dependency only when a few
  lines of code cannot do the same work. If you take a shortcut deliberately, add a
  `ponytail:` comment. The comment gives the limit and the upgrade path.
- **context.Context.**
  - `ctx` is the first parameter. Do not keep it in a struct.
  - Pass the ctx of the caller to each layer: gRPC handler, policy, store, CertMagic.
  - Give each client RPC a deadline with `context.WithTimeout`.
  - Use `context.WithoutCancel` only for work that must continue after the request, for
    example an audit write.
  - The auth interceptor puts the authenticated caller in ctx with an unexported key type.
- **gRPC errors.** Return `status.Error` with a specific code: `Unauthenticated`,
  `PermissionDenied`, `FailedPrecondition`, `Unavailable` or `InvalidArgument`. A plain error
  gets to the client as `Unknown`.
- **Logging.** Use `log/slog` with structured fields: `dns_name`, `machine_id`, `error`. Use
  the `*Context` functions when a ctx is available. Do not log private keys, enrollment keys or
  tokens.
- **Shutdown.** `server.Run(ctx, …)` stops when ctx is canceled.
  - It calls `GracefulStop`. After 20 s it calls `Stop`, because renewal streams stay open
    until the client disconnects.
  - A handler that runs for a long time must return when `stream.Context()` is done.
  - The HTTP and metrics listeners use `stopCtx`, which ends `server.shutdown-delay` after SIGTERM, so
    that `/readyz` gives 503 during the delay. `run` waits for them before it closes the database.
- **Files with key material.** Write the file to a temporary file, then rename it. Use mode
  `0600`.
- **Key types.** New certificate keys are ECDSA P-384 (CNSA 1.0). Encrypt values at rest with
  AES-256-GCM.
- **Migrations.** The project has no release yet, so `pkg/store/migrations/001_schema.sql` is the
  schema. Change it in place. Do not add a file to change a table. A developer makes the database
  again after a change. From the first release, add a file `NNN_name.sql` with the next number
  and do not change a file that is released.
  - After the first release, a file runs in its own transaction with `lock_timeout = 3s`. A
    lock timeout is tried again.
  - After the first release, an old replica runs on the new schema during a rolling update. Add
    a column or a table first and remove the old one in a later release. Add a constraint as
    `NOT VALID`, then `VALIDATE CONSTRAINT`.
  - A statement that cannot run in a transaction, for example `CREATE INDEX CONCURRENTLY`, goes
    in its own file. The first line is `-- intercert:no-transaction`. The file has one statement
    that is safe to repeat (`IF NOT EXISTS`).
  - Use `BIGINT GENERATED ALWAYS AS IDENTITY` for a new key, `timestamptz` for a time, and
    `text` with `CHECK` for an enumeration.
  - Do not use a PostgreSQL keyword (`pg_get_keywords()`) or a reserved word of the SQL standard
    as a column name. `TestNoKeywordColumns` makes sure of the PostgreSQL keywords. `id` and
    `state` are only non-reserved words of the SQL standard, so they are permitted.
  - Do not add an index on a column that a hot update changes (`last_seen`, `reported`). The
    index stops HOT updates.
- **No Kubernetes dependency.** Do not import `k8s.io/*` or `sigs.k8s.io/*`. Kubernetes
  support comes from general conventions only: configuration from the environment and
  files, `/healthz` and `/readyz`, a drain on SIGTERM, JSON logs and Prometheus metrics.
- **Tests.**
  - Use the standard `testing` package. Use table-driven tests where they apply.
  - Use `testing/synctest` for tests that depend on time or goroutines. Do not use real sleeps.
  - To make a fake gRPC peer, implement the generated client or server interface. Use
    `pkg/client/client_test.go` as an example.
  - Run the tests with `-race`.
  - Do not add testify. The project removed it.
- **Lint.** `.golangci.yml` is the golden configuration of maratori, pinned to v2.15.0.
  - Use golangci-lint 2.15.0. Update the configuration and the tool together.
  - Mark each local change in the configuration with an `intercert:` comment.
  - `mnd` is off. Name a number only if it occurs more than once or must agree with another value.
  - Correct the code before you add `//nolint`. A `//nolint` must name the linter and give a
    reason. nolintlint makes sure that it does.
  - The tree has no lint issues. CI keeps it that way.
  - `buf lint` uses the STANDARD rules in `buf.yaml`, with buf 1.75.0. Give each RPC its own
    request and response message. To return a shared message, put it in a field of the response.
  - Scoped exclusions (marked `intercert:`) cover these items:
    - Cobra and `-ldflags` globals and `init` in `cmd/` and `main.go`.
    - The logger of the process in `cmd/`.
    - `certmagic.UserAgent`.
    - `testpackage`.
  - golangci-lint shows four "Skipped 0 issues" warnings. They come from upstream rules that
    do not match code yet. Do not change these rules.

## Writing conventions

- Write all prose in Simplified Technical English (ASD-STE100), pragmatic mode. This
  applies to:
  - `README.md`, `AGENTS.md` and the files in `docs/`.
  - Doc comments and code comments.
  - Error strings, log messages and command help text.
  - Commit messages.
- Use the rules of STE:
  - Procedures: imperative, not more than 20 words in each sentence.
  - Descriptions: not more than 25 words in each sentence.
  - Use only these modal verbs: can, will, must.
  - Do not use semicolons or contractions.
  - Put a condition before the command: "If X, do Y."
- Use one word for one concept:

  | Concept | Use | Do not use |
  |---|---|---|
  | settings of a program | configuration | config, settings (in prose) |
  | make sure that something is true | make sure that | check, verify, ensure, confirm |
  | list of allowed domains | domain allowlist | whitelist |
  | a host that runs the client | machine | node, host (for a client) |
  | a server pod | replica | instance |
  | secret for enrollment | enrollment key | token |

- `README.md` tells what the code does now, not the future work. Update it in the same
  commit as the change in behavior.
- Commits: the subject is an imperative sentence of 50 characters or fewer. The body tells why.
  Make one commit for each logical change.

## Security status

Read this before you change the server or the client.

The gRPC transport uses TLS 1.3 and client certificates. The policy decides each enrollment and
each DNS name.

- Do not add a plaintext or `--insecure` mode.
- Each new method needs a client certificate. If a method must work without one, add it to
  `isPublic` in `pkg/server/auth.go` and give the reason. Today only the health service,
  `Enroll` and `GetEnrollment` are public.
- Do not log enrollment keys. Log the key name only.
- The audit interceptor in `pkg/server/audit.go` writes an event for each new method
  automatically. If a request or response has a new field that an auditor needs, add it in
  `record`. Do not add keys, CSRs, certificates or tokens to an audit event.
- Use `identity.TLSConfig()` for each new TLS listener or client.
- Administration goes through `AdminService` with OIDC. Do not add other admin paths.
  - Each admin method needs a bearer token that `tokenVerifier` verifies. A client certificate
    never authorizes an admin method, and a token never authorizes a machine method.
  - The web UI calls the `AdminService` methods in the process. Do not add a database call
    to a UI handler.
  - Do not load a script or a style from another origin. The Content-Security-Policy allows
    only the server itself. Do not use inline styles or scripts.
  - `CheckCertificate` connects only to a name that has a certificate in storage. Keep this
    limit, so that the method cannot reach other hosts from the server.
  - A check request on the renewal stream has a name and an ID only. The client connects
    only to the `check` address in its own configuration. Do not send an address to a client.
  - `CreateEnrollmentKey` is the only place that makes a key. The server keeps only the hash and
    shows the key once. Do not log the key or put it in an audit entry. The UI page that shows the
    key must send `Cache-Control: no-store`.
  - The policy is in the database. A change of a rule or a key goes through `AdminService`, which
    checks the rule with `config.ParseRule` and makes sure that each key exists.
  - Each admin method calls `require` with its role first. A decision writes its audit entry in
    the same transaction (`store.InTx`). `RenewCertificate` is the exception. It writes its entry
    after the renewal, also for a failed renewal, because the CA counted the order and the
    renewal is too slow for a transaction.
- Connections and metrics:
  - `store.Open` sets `lock_timeout`, `statement_timeout`, `idle_in_transaction_session_timeout`
    and `application_name` on each connection. A hot path must not write a row on each call.
    `SeenMachine` writes at most each 10 seconds. `store.Prune` runs on one replica at a time.
  - `server.database-max-connections` limits the pool. No code may hold a connection while it waits
    for another one or for a lock. `PostgresStorage.Lock` waits without a connection. The `Listen`
    handler must give each `ChannelUnlock` message to `PostgresStorage.Unlocked`.
  - A metric label must never be a serial number, a fingerprint, a machine ID or another value
    with many members. Use a DNS name or a fixed state. `dbCollector` reads the database at most each
    30 seconds.
- A CertMagic lock has a lease of 5 minutes, which a refresh extends each 20 seconds. If the refresh
  finds that the replica does not hold the lock (`errLockLost`), it logs an error and stops.
- The server must start when the OIDC issuer is down. `tokenVerifier` gets the discovery document at
  the first use after the issuer is up. Until then, admin calls give `Unavailable` and the web UI gives 503.
- If the first order of the server certificate fails, `obtainUntilReady` orders again after the pause.
  For both certificate sources, readiness requires a certificate within its validity period.
- The key replacements of a compromised revoke stop when the server stops. Each name that did not
  start has a `replace_key_failed` audit entry. The renewal in progress stops with the server, and
  also has a `replace_key_failed` entry. The name has no entry only if the process is killed first.
  A forced renewal (`forceRenew`) also stops when the server stops.
- Before the renewal, `renewAndRevoke` records the old certificate in `pending_revocations` (public
  certificate only). If renewal fails, remove only the row of that attempt by ID.
  Each compromised revoke of a machine with the name first revokes these certificates
  (`revokePending`). Do not add this table to
  `store.Prune`: a row must stay until the CA revoked the certificate or the certificate expired.
- Settings that an administrator changes at run time are in the `settings` table
  (`store.LoadSettings`). Do not add a configuration key for such a value. A client gets a setting in
  the response of `Ping`. Each new setting needs a limit in `UpdateSettings` and an audit detail.
- Notifications are not reliable. Postgres does not keep a notification for a connection that is
  down. Do not use a notification as the only way to tell a replica or a client about a change.
  `Listen` pings its connection and calls `gap` after a new connection. `gap` drops the cache of the
  authenticator and makes all streams reconcile, and the server then sends all certificates that it
  has. The client asks for each certificate after each new renewal stream.
- Messages to the Slack webhook go through `notifier.notify`. It never blocks, and it drops a message
  when the queue is full. The worker claims each message in `notifications` before it posts, so that
  the replicas send it one time. Do not log the webhook URL. Do not put keys, certificates or full
  machine IDs in a message.
- Deny, revoke and delete send `ChannelMachine`. Each replica then drops the machine from the auth
  cache and ends its renewal streams. After a gap, the replica drops the whole cache. The cache TTL
  of 30 seconds is the fallback.
- A revoke as compromised renews each name of the machine with `forceRenew`, and revokes the old
  certificate at the CA only after the renewal works (`replaceKey`). Do not revoke a certificate
  that the machines still need.
- A delete of an enrollment key does not change the machines that used it, so their decisions stay
  the same. `AddEnrollmentKey` refuses a name that a machine still has (`ErrKeyNameUsed`), so that a
  new key with that name does not give them its rules. A rule change locks its keys
  (`LockEnrollmentKeys`), so that a rule cannot name a key that a parallel delete removes.
- An enrollment key can have a use limit. `useEnrollmentKey` counts a use in the transaction of the
  enrollment. A used-up key gives the same error as an unknown key. A used-up key does not change
  the decisions for the machines that enrolled with it.
- The server logs the start and the end of each ACME order (`trackOrder`) and keeps the orders that run
  now in `acme_orders`. `admitOrder` writes the row at `cert_obtaining`. It counts the rows with the
  events against the rate limits in one transaction under one lock (`store.AdmitOrder`), so that
  replicas cannot use the last place of a limit together. `RecordACMEEvent` must take the same
  lock to replace an active order with its result. `ListOrders` ignores a row that is older
  than `MaxOrderAge`, so a replica that stopped does not block orders. Certificates are in `certificate_history` as data only, never the certificate
  or the key. Add each new history table to `store.Prune`.
- Operations must reach the client at once, and a manual retry must be possible.
  - Serialize requests for the same DNS name from `IssueCert` through delivery and retry updates.
    Different certificates can have the same `NotBefore`. Keep certificate checks independent.
  - An event from the server runs at once and does not wait for a scheduled retry.
  - Prevent a thundering herd before you make an event fast. An event for more than one stream
    goes to each stream after a random delay (`spread`). The client waits a random time before
    the reconcile after a new stream (`syncSpread`), and its reconcile interval has jitter. An
    event for one machine, for example `ReconcileMachine`, has no delay.
  - Do not drop an event without a sign. If a stream cannot take an event, end the stream
    (`renewalSubscriptions.send`). The client then connects again and reconciles.
  - A change that can allow a name must call `reconcileNow` (`DecideNames`, the policy methods).
  - `ReconcileMachine` and `SIGHUP` on the client (`systemctl reload`) are the manual reconcile.
    `RenewCertificate` is only the escape hatch for an ACME renewal on the server. Do not use
    it to resend a certificate.
- A claim in the database that a replica holds for a long time must have a lease that the
  holder extends (`renew_claims`, `certmagic_locks`). A claim without a lease stays after a crash.
- Concurrency tests: `pkg/server/chaos_test.go` runs three replicas on one database with a fake CA.
  Each change to the issuance path, to the storage locks or to a limit must pass it with
  `-race`. When you find a concurrency bug, add a case there.
- State that more than one replica uses must be in Postgres, not in memory. The limit of the forced
  renewal (`renew_claims`) and the count of ACME orders (`acme_events`, `acmeBlocked`) are examples.
  A failed order pauses its name (`acme_pauses`). `pauseBeforeOrder` stops each order of a paused name
  in the `cert_obtaining` event, so do not start an ACME order that bypasses CertMagic. Count against
  the rate limits only the events that the CA saw (`countsForCA`). `skipUnusedRenewal` stops the
  renewal of a name that no approved machine reported in 7 days, and removes it from the cache.
  An order that the server stops (`context.Canceled`) writes no event and no pause. A renewal skips
  the account limit and the registered-domain limit, but meets the per-name limit and the
  failed-validation limit, as at Let's Encrypt.
  Add each new table of history to `store.Prune`, so that `server.history-retention` removes its
  old rows. Take `lockRules` when you change the order of the policy rules. The orders of each machine
  (`machine_orders`) and `acmeBlocked` protect the limits of the CA for all replicas.
- Each path that gives a certificate or a renewal event to a machine must call
  `policy.authorize`. A policy decision is `FailedPrecondition` (pending) or `PermissionDenied`.
  `IssueCert` reads the machine from the database and decides again before it returns a key.
  This also applies when the certificate was already in storage.
  The client does not retry these codes.

## Upstream issues

Open issues in CertMagic (v0.25.6) and Caddy can affect intercert. If you update CertMagic,
examine this list again. Obey these rules until the issues are closed:

- Use `ACMEIssuer` directly. Do not wrap it in another issuer (CertMagic #424: ARI `replaces`).
- Do not use an ACME profile without a CommonName (CertMagic #356).
- Do not call `CleanStorage` (CertMagic #426).
- Keep `--email` required (CertMagic #420).

| Issue | Effect | What intercert does |
|---|---|---|
| certmagic#420 | Concurrent requests without an email make an account with `mailto:default`. | `--email` is required. |
| certmagic#427 | The propagation check passes when only one nameserver has the record. | `--dns-propagation-delay`. PR #432 has the fix. |
| certmagic#417 | ARI with a window but no selected time renews at once, possibly again and again. | Watch the renewal count in the metrics. PR #418 has the fix. |
| certmagic#431 | A failed save at renewal deletes the stored certificate. | Nothing. The storage is Postgres, and each write is a transaction. |
| certmagic#356 | CertMagic saves by name and loads by CommonName. | Use the classic profile until PR #373. |
| certmagic#424 | A wrapped issuer does not send ARI `replaces`. | Use `ACMEIssuer` directly. |
| certmagic#426 | `CleanStorage` can delete a site during its first save. | intercert does not call it. Expired certificates stay in the database. |
| certmagic#205 | Storage locks have no fencing tokens. | The lease locks have the same limit. |
| caddy#8427 | Shared storage can rotate a CA to a pair that does not match. | The server makes the identity CA once, under a storage lock. |
| caddy#7897 | Renewal workers race with the cache at start. | `GetConfigForCert` reads `magic` after the server sets it. |
| caddy#8431 | No certificate right after start. | `/readyz` gives 503 until the server has its certificate. |
| certmagic `cert_obtaining` event | An error from `OnEvent` in this event stops an order (with `ErrNoRetry`, also the retries). | `pauseBeforeOrder` uses it to stop the orders of a paused name. If CertMagic changes the event, `TestFailedOrderStopsOtherReplicas` fails. |
| certmagic `CacheManagedCertificate` | The certificate and its key are separate files in storage, so a load during a save on another replica can see a mismatch. | `loadManaged` tries again up to 5 times. |

## Later work: DNS-PERSIST-01

DNS-PERSIST-01 binds a domain to an ACME account with one TXT record at
`_validation-persist.<domain>`. After this setup, the server needs no DNS API credentials.
On 2026-12-06 these items blocked the work:

- The record format changed in `draft-ietf-acme-dns-persist-04` (2026-12-01).
- CertMagic v0.25.6 has no support. acmez has draft-00 helpers only (PR #65 for draft-04 is open).
- Let's Encrypt supports it on staging only, with no date for production.

If acmez has draft-04 in a release and Let's Encrypt production supports it, examine it again.
