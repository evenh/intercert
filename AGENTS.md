# AGENTS.md

Guidance for coding agents (and humans) working on intercert. Keep it current: every change that
adds a convention, command, package or config key updates this file in the same commit.

## What this is

intercert brings ACME (Let's Encrypt) certificates to machines that cannot answer HTTP or
TLS-ALPN challenges. A **server** obtains certificates with DNS-01 through CertMagic and delivers
them over gRPC to **clients**, which store them on disk and receive renewal events.

## Layout

| Path | What |
|---|---|
| `main.go`, `cmd/` | Cobra commands: `serve`, `client`, `version`. Config through viper (`~/.intercert/config.yaml`). |
| `proto/api/v1alpha1/api.proto` | API definition. Regenerate with `make proto` (needs `buf`). |
| `pkg/api/v1alpha1/` | Generated code. Never edit by hand. |
| `pkg/server/` | Issuer service (CertMagic), domain whitelist, renewal fan-out. |
| `pkg/client/` | Client run loop, worker queue, renewal watch, reconcile, certificate storage. |
| `pkg/dnsprovider/` | libdns provider lookup (DigitalOcean today). To add a provider, add a `case` in `GetProvider` and one constructor file. |
| `pkg/logging/` | `NewLogger(w, debug)` and the CertMagic zap → slog bridge. `cmd/` owns the process logger and calls `slog.SetDefault`. Packages get a `*slog.Logger` injected. |
| `.github/workflows/ci.yml` | vet, race tests, golangci-lint, no-Kubernetes guard, cross-builds. |

## Commands

```bash
go test -race ./...      # required before every commit
go vet ./...
golangci-lint run ./...  # or `make lint`; config in .golangci.yml (see below)
make build               # dist/intercert
make proto               # after editing .proto
GOOS=windows go build ./... && GOOS=linux go build ./...   # cross-build check
```

Live ACME and DNS are never part of automated tests.

## Conventions

- **Go version:** follow `go.mod` (currently 1.27). Use modern stdlib (`slices`, `maps`,
  `sync.WaitGroup.Go`, `log/slog`, range-over-int).
- **Minimal code:** take the simplest thing that works. Prefer the stdlib, then a dependency
  already in `go.mod`, and add a new dependency only when a few lines cannot do the job. Add no
  interface with only one implementation. Mark a deliberate shortcut with a `ponytail:` comment
  that names its limit and the upgrade path.
- **context.Context:** it is the first parameter and is never stored in structs. Propagate the
  caller's ctx all the way down (gRPC handler → policy → store → CertMagic). Every client RPC
  gets a `context.WithTimeout`. Use `context.WithoutCancel` only for work that must outlive the
  request, such as audit writes. The authenticated caller travels in ctx (unexported key type)
  and is set by the auth interceptor.
- **gRPC errors:** return `status.Error` with a specific code (`Unauthenticated`,
  `PermissionDenied`, `FailedPrecondition`, `Unavailable`, `InvalidArgument`). Raw errors reach
  the client as `Unknown`.
- **Logging:** use `log/slog` with structured fields (`dns_name`, `machine_id`, `error`). Never
  log private keys, enrollment keys or tokens.
- **Shutdown:** the server's `Run(ctx, …)` stops on ctx cancel. It calls `GracefulStop` and
  falls back to `Stop` after 20 s, because renewal streams only end when the client leaves.
  Long-lived handlers must return when `stream.Context()` is done.
- **Files with key material:** write atomically (temp file + rename) with mode `0600`.
- **No Kubernetes dependency:** never import `k8s.io/*` or `sigs.k8s.io/*`. Kubernetes support
  comes from generic conventions only: config from env and `*_file`, `/healthz` and `/readyz`,
  SIGTERM drain, JSON logs, Prometheus `/metrics`.
- **Tests:**
  - use the stdlib `testing` package and table-driven tests where they fit;
  - use `testing/synctest` for anything time- or goroutine-dependent, never real sleeps;
  - fake gRPC peers by implementing the generated client/server interfaces (see
    `pkg/client/client_test.go`);
  - always run with `-race`.
  
  Do not add testify. The project dropped it.
- **Lint:** `.golangci.yml` is the maratori golden config pinned to v2.15.0, matching
  golangci-lint 2.15.0. Bump the config and the tool together.
  - Mark local changes with an `intercert:` comment.
  - Do not add `//nolint` without a specific linter and a reason (nolintlint enforces this).
    Prefer fixing the code.
  - The tree is lint-clean, and CI keeps it so.
  - Scoped exclusions (all marked `intercert:`) cover:
    - cobra/ldflags globals and `init` in `cmd/` and `main.go`;
    - the process logger in `cmd/`;
    - `certmagic.UserAgent`;
    - `testpackage`.
  - The four "Skipped 0 issues" warnings come from upstream rules that match nothing yet.
    Leave them as upstream wrote them.
- **Docs:** `README.md` describes what the code does **now**, not what is planned. Update it in
  the same commit as the behaviour change.
- **Commits:** a short imperative subject (≤ 50 characters, e.g. "Keep certificate retries
  inside each worker") and a body that explains why. One logical change per commit.

## Security status (read before touching the server or the client)

The gRPC transport is currently **plaintext and unauthenticated** (finding #1). Do not add
features that widen this exposure.
