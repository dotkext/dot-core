# dot-core

The foundation of the **dot service ecosystem**: a Go microservice kernel plus
the master identity provider. New services are built *from* this repository —
they import its packages, reuse its contracts and inherit its operational
behavior — so every hard problem is solved once.

**Guiding principle:** make the tenth service as cheap as the second. Everything
that would be copy-pasted between services lives in `pkg/`; everything a service
author would otherwise decide alone (errors, auth, telemetry, migrations,
shutdown) has exactly one blessed implementation.

---

## Contents

- [Architecture](#architecture)
- [Quickstart](#quickstart)
- [Authentication model](#authentication-model)
- [Database](#database)
- [Adding a service](#adding-a-service)
- [Configuration](#configuration)
- [Observability and scaling](#observability-and-scaling)
- [Testing](#testing)
- [Deployment](#deployment)
- [Continuous delivery](#continuous-delivery)
- [Project layout](#project-layout)
- [License](#license)
- [Security notes and limits](#security-notes-and-limits)

---

## Architecture

```
                     ┌─────────────────────────────────────────────┐
                     │                 dot-core                    │
                     │                                             │
                     │  api/proto ──► gen/      (reusable API)     │
                     │  pkg/*                   (shared kernel)    │
                     │  services/auth           (master identity)  │
                     │  tools/newservice        (scaffolding)      │
                     └──────────────────────┬──────────────────────┘
                                            │ imported as a Go module
        ┌──────────────┬───────────────┬─────┴─────────┬──────────────┐
        ▼              ▼               ▼               ▼              ▼
    dot-billing     dot-notifier   dot-reporting   dot-<any>     (future)
        │              │               │               │
        └────────── gRPC (typed, round-robin) ─────────┘
                       │                       │
                 ┌─────▼──────┐         ┌──────▼───────┐
                 │  Postgres  │         │    NATS      │
                 │ (primary + │         │  JetStream   │
                 │  replicas) │         │              │
                 └────────────┘         └──────────────┘
                       │
              ┌────────▼─────────┐
              │  dot-auth (JWKS) │  all services verify tokens locally
              └──────────────────┘
```

Two rules create the whole design:

1. **One authenticator, many verifiers.** Only `dot-auth` sees credentials.
   It signs short-lived EdDSA JWTs and publishes a JWKS document. Every other
   service verifies tokens locally against cached keys — authentication adds no
   network hop and cannot become a scaling bottleneck.
2. **Contracts, not glue.** `api/proto` is the single source of truth. Generated
   clients/servers are committed, so consumers need no protobuf toolchain.

---

## Quickstart

### With Docker Compose and a bundled Postgres

```sh
docker compose -f deploy/compose/docker-compose.yml up --build
```

The service is reachable at `localhost:50051` (gRPC) and `localhost:8080`
(health, metrics, JWKS, email links). Postgres is published on `localhost:5433`
to avoid clashing with a local server on 5432.

### With Docker Compose and an external Postgres

```sh
DOT_DB_URL="postgres://user:pass@host:5432/db?sslmode=disable" \
  docker compose -f deploy/compose/docker-compose.external-db.yml up --build
```

Only the auth service receives the DSN; the stack does not start a database.

### Local, against Compose Postgres

```sh
docker compose -f deploy/compose/docker-compose.yml up -d postgres
DOT_ENV=dev DOT_DB_URL="postgres://dot:dot@localhost:5433/dot?sslmode=disable" \
  go run ./services/auth/cmd/auth
```

NATS and the OTLP collector are optional locally; without `DOT_NATS_URL` the
service still runs, minus cross-service revocation broadcast.

Try the public surface:

```sh
curl -s http://localhost:8080/.well-known/jwks.json | jq .
curl -s http://localhost:8080/readyz
```

Register and log in with any gRPC client (example with
[grpcurl](https://github.com/fullstorydev/grpcurl)):

```sh
grpcurl -plaintext -d '{
  "email": "alice@example.com",
  "username": "alice",
  "password": "correct horse battery staple"
}' localhost:50051 dot.auth.v1.AuthService/Register

grpcurl -plaintext -d '{"identifier":"alice","password":"correct horse battery staple"}' \
  localhost:50051 dot.auth.v1.AuthService/Login
```

Use the returned access token on protected calls:

```sh
grpcurl -plaintext -H "authorization: Bearer <access_token>" \
  localhost:50051 dot.auth.v1.AuthService/GetUser
```

---

## Authentication model

### Humans

1. `Register` creates a user; passwords are hashed with **argon2id** (parameters
   are embedded in the hash, so they can be raised later).
2. `Login` returns a 15-minute access JWT and a rotating refresh token.
3. Refresh tokens are opaque, stored only as SHA-256 hashes, and rotate on every
   use. Replaying a rotated token is treated as theft: the entire session family
   is revoked (`refresh_token_reused`).
4. `Logout` revokes the refresh session family and, when the access token is
   supplied, broadcasts its `jti`.

Every session stores the access-token `jti` it issued, so password changes,
resets, deletion and "sign out everywhere" invalidate live access tokens
immediately over NATS instead of waiting for the 15-minute expiry.

### Email verification

- `DOT_AUTH_REQUIRE_EMAIL_VERIFICATION=true` makes `Register` send a 24-hour
  single-use link and makes `Login` reject unverified accounts
  (`email_unverified`).
- `VerifyEmail` consumes the token. `ResendVerificationEmail` invalidates the
  previous link and is enumeration-safe (it always succeeds).
- When the flag is false, registration marks the address verified and no email
  is sent.

### Password reset and email change

- `RequestPasswordReset` emails a 1-hour single-use link, always succeeds, and
  invalidates outstanding reset links.
- `ResetPassword` consumes the token, re-hashes the password, signs out every
  session (broadcasting live jtis), and sends a notification.
- `ChangeEmail` requires the current password and sends the confirmation to the
  **new** address; `ConfirmEmailChange` swaps it, marks it verified and notifies
  the old address.

### Account deletion

`DeleteAccount` requires the password and anonymizes the account: credentials,
sessions, API keys and outstanding email tokens are destroyed. The row remains
as a tombstone (`deleted-<uuid>@invalid`, status `deleted`) and the address
becomes reusable. Pseudonymous audit history is retained.

### Sessions

`ListSessions` shows active devices (IP, user agent, timestamps) and marks the
current one. `RevokeSession` signs out one device; `RevokeAllSessions` signs out
everything, optionally keeping the caller (`except_current`). Every revocation
broadcasts the affected access-token jtis.

### Email delivery

With `DOT_SMTP_HOST` set, messages go through SMTP (STARTTLS by default).
Without it, a **log mailer** prints the full message, including links, to
stdout in development; outside development it only warns that delivery is
unconfigured, so tokens never leak into production logs. Emailed links target
built-in browser endpoints:

```
GET  /v1/auth/verify-email?token=...
GET  /v1/auth/confirm-email-change?token=...
GET  /v1/auth/reset-password?token=...   (form)
POST /v1/auth/reset-password             (form submit)
```

Set `DOT_AUTH_REDIRECT_URL` to send users back to your app after an action with
`?status=ok|error`; otherwise a small built-in page is rendered.

### Services (machine-to-machine)

Each service owns an Ed25519 keypair registered with the master. To obtain a
token it signs a single-use challenge:

```go
nonce := make([]byte, 32)
rand.Read(nonce)
issuedAt := time.Now()
sig := auth.SignServiceChallenge(priv, "dot-billing", issuedAt, nonce)
// IssueServiceToken(service_name, nonce, issued_at, signature, scopes)
```

The master verifies the signature, rejects stale timestamps and replayed
nonces, checks that requested scopes are a subset of the registration, and mints
a short-lived `kind=service` token. No shared secrets, no PKI to operate.

Register service identities at bootstrap with `DOT_AUTH_SERVICE_SEEDS`:

```json
[{"name":"dot-billing","public_key":"<base64 ed25519 public key>","scopes":["users:read"]}]
```

### API keys

`CreateApiKey` mints a `dot_<id>_<secret>` key. Only the hash and prefix are
stored; the secret is returned once. Keys carry scopes and are checked by
`Introspect`.

### Verification and revocation

- Downstream services run `auth.NewRemoteVerifier(...)` against
  `/.well-known/jwks.json`. Keys are cached, and an unknown `kid` triggers an
  immediate refresh (rotation is seamless).
- `pkg/grpcx` installs the verifier as an interceptor; handlers call
  `auth.RequireScopes(ctx, ...)`.
- Revocations are broadcast on `dot.auth.revocations`. Every service keeps a
  small local denylist, so revocation is immediate and *distributed* — no
  per-request introspection call.
- Access tokens live 15 minutes, which bounds the exposure window even when the
  bus is disabled.

| RPC | Auth |
|---|---|
| `Register`, `Login`, `Refresh`, `Logout`, `Introspect`, `IssueServiceToken` | public by design |
| `VerifyEmail`, `ResendVerificationEmail`, `RequestPasswordReset`, `ResetPassword`, `ConfirmEmailChange` | public by design (single-use tokens and rate limits protect them) |
| `GetUser`, `ChangePassword`, `ChangeEmail`, `DeleteAccount`, `CreateApiKey`, `RevokeApiKey`, `ListSessions`, `RevokeSession`, `RevokeAllSessions` | bearer token required |
| `GetDatabaseConnection` | service token required (returns only the caller's DSN) |

---

## Database

Postgres is the only supported engine, chosen for horizontal scale, MVCC and
operational maturity:

```
DOT_DB_URL=postgres://user:pass@host:5432/dot?sslmode=disable
```

- **One pool.** `pgx` backs both ent and health checks; pool size and connection
  lifetime are configurable via `pkg/database` options.
- **Ent is the schema source of truth.** Auto-migration runs at startup for
  development, tests and simple deployments.
- **Replica-safe migrations.** Schema creation is serialized with a Postgres
  advisory lock, so a rolling deploy never runs two competing migrations.
- **Explicit conventions.** UUIDs are generated in application code, structured
  data uses JSON text, and timestamps are owned by ent — no hidden database
  extensions or dialect-specific casts.
- **Versioned migrations available.** `pkg/migrate.Apply` runs reviewed `.sql`
  files from `migrations/postgres/`, generated from the same ent schema with the
  [Atlas](https://atlasgo.io/) CLI.

The integration suite runs against Postgres (`DOT_TEST_POSTGRES_URL`) and skips
otherwise, so tests never depend on a particular local installation.

### Runtime connection provisioning

A service repository never needs a database connection string. The master can
hold a **sealed per-service DSN** and hand it to the service at startup:

```json
[{
  "name": "dot-billing",
  "public_key": "<base64 ed25519 public key>",
  "scopes": ["users:read"],
  "database_url": "postgres://dot_billing:secret@postgres:5432/billing?sslmode=disable"
}]
```

The DSN is encrypted with the master key (AES-256-GCM) before storage. At
startup the service:

1. authenticates with its Ed25519 service identity,
2. calls `GetDatabaseConnection` and receives only **its own** DSN,
3. opens and owns its pool, migrations and queries with `pkg/database`.

Client helpers:

- `bootstrap.OpenDatabase(ctx, cfg)` — uses `DOT_DB_URL` when set (local
  development), otherwise fetches the provisioned DSN.
- `pkg/dbconfig` + `pkg/serviceauth` — compose the same flow manually when a
  service needs custom client credentials or pool tuning.

Required service-side configuration when `DOT_DB_URL` is unset:

| Variable | Meaning |
|---|---|
| `DOT_SERVICE_NAME` | Registered identity name |
| `DOT_AUTH_SERVICE_ADDR` | Auth gRPC target, e.g. `dns:///dot-auth:50051` |
| `DOT_SERVICE_PRIVATE_KEY` | Ed25519 seed/key (base64 or hex) |

Re-seeding a service with a new `database_url` rotates the connection; restart
consumers to pick it up. Connections are delivered over authenticated gRPC, so
production must use TLS/mTLS between services. Dynamic short-lived database
roles are a future extension; the static DSN is the current contract.

---

## Adding a service

```sh
task new:service -- billing
# or: go run ./tools/newservice -name billing
```

The generator emits a service that already has:

- the standard gRPC server with recovery, metrics, tracing, logging, auth and
  error translation,
- Postgres and ent wiring,
- health/readiness endpoints and graceful shutdown,
- an optional NATS connection,
- a distroless Dockerfile and README.

Then define `api/proto/dot/billing/v1/billing.proto`, run `buf generate`, and
register the generated server in `main.go`. Business logic goes in
`internal/core`; transport adapters in `internal/handler`.

---

## Configuration

All configuration is environment-only (12-factor). Common variables:

| Variable | Default | Meaning |
|---|---|---|
| `DOT_ENV` | `dev` | `dev`, `staging`, `prod`. Enables pretty logs in dev. |
| `DOT_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error` |
| `DOT_GRPC_ADDR` | `:50051` | gRPC listen address |
| `DOT_HTTP_ADDR` | `:8080` | HTTP (health/metrics/JWKS) listen address |
| `DOT_DB_URL` | `postgres://dot:dot@localhost:5433/dot?sslmode=disable` | Local override; unset to use provisioning |
| `DOT_AUTH_SERVICE_ADDR` | empty | Auth gRPC target for runtime config retrieval |
| `DOT_SERVICE_PRIVATE_KEY` | empty | Ed25519 identity used to fetch the DSN |
| `DOT_NATS_URL` | empty | Enables the event bus |
| `DOT_OTLP_ENDPOINT` | empty | OTLP gRPC traces |
| `DOT_AUTH_ISSUER` / `DOT_AUTH_AUDIENCE` | `dot-auth` / `dot` | JWT validation |
| `DOT_AUTH_JWKS_URL` | empty | JWKS URL for downstream services |
| `DOT_SMTP_HOST` | empty | Enables SMTP; empty uses the log mailer |
| `DOT_SMTP_PORT` / `DOT_SMTP_TLS` | `587` / `starttls` | Relay port and TLS mode (`none`, `starttls`, `tls`) |
| `DOT_SMTP_USERNAME` / `DOT_SMTP_PASSWORD` | empty | Optional SMTP AUTH |
| `DOT_SMTP_FROM` | `dot-auth@localhost` | Envelope sender |
| `DOT_SHUTDOWN_TIMEOUT` | `15s` | Graceful drain budget |

Auth service only:

| Variable | Default | Meaning |
|---|---|---|
| `DOT_AUTH_MASTER_KEY` | — | **Required outside dev.** 32-byte base64/hex key sealing signing keys |
| `DOT_AUTH_ACCESS_TTL` | `15m` | Access token lifetime |
| `DOT_AUTH_REFRESH_TTL` | `720h` | Refresh token lifetime |
| `DOT_AUTH_KEY_ROTATION_INTERVAL` | `168h` | Max age of the active signing key |
| `DOT_AUTH_KEY_GRACE` | `720h` | How long retired public keys stay published |
| `DOT_AUTH_ALLOW_REGISTRATION` | `true` | Public registration gate |
| `DOT_AUTH_API_KEY_TTL` | `2160h` | Default API key lifetime |
| `DOT_AUTH_SERVICE_CLOCK_SKEW` | `5m` | Challenge freshness window |
| `DOT_AUTH_SERVICE_SEEDS` | empty | JSON service identities created at startup |
| `DOT_AUTH_REQUIRE_EMAIL_VERIFICATION` | `false` | Block login until the email is verified |
| `DOT_AUTH_VERIFY_TOKEN_TTL` | `24h` | Verification link lifetime |
| `DOT_AUTH_RESET_TOKEN_TTL` | `1h` | Password-reset and email-change link lifetime |
| `DOT_AUTH_LINK_BASE` | `http://localhost:8080` | Public base URL used in emails |
| `DOT_AUTH_REDIRECT_URL` | empty | Optional browser redirect after token actions |

---

## Observability and scaling

- **Logs:** `slog`, JSON in staging/prod, human-friendly in dev; every record
  carries `service`, `version`, `trace_id` and `span_id`.
- **Traces:** OpenTelemetry over OTLP. gRPC, bus publish/consume and database
  calls are instrumented. Trace context travels in event envelopes.
- **Metrics:** Prometheus at `/metrics`:
  `dot_grpc_server_requests_total`, `dot_grpc_server_duration_seconds`,
  `dot_bus_published_total`, `dot_bus_consumed_total`.
- **Health:** `/livez` never touches dependencies; `/readyz` checks the
  database and bus, and is withdrawn first during shutdown.
- **Scaling:** every service is stateless (config from env, state in Postgres or
  NATS). gRPC clients load-balance round-robin over DNS; Kubernetes runs 2+
  replicas behind an HPA and a PDB. Migrations run as an advisory-locked release
  step, never in the request path. Scale reads with Postgres replicas and writes
  with partitioning; the service layer stays unchanged.

---

## Testing

```sh
go test ./...        # unit tests; database-backed suites skip without a URL

task db:up           # start the Compose Postgres on localhost:5433
DOT_TEST_POSTGRES_URL=postgres://dot:dot@localhost:5433/dot?sslmode=disable \
  go test ./...      # full suite, including identity lifecycle and gRPC e2e

task test:race       # race detector with the database suite
```

Coverage highlights:

- password hashing and PHC parsing,
- local and remote JWKS verification,
- domain-error ↔ gRPC round trips,
- Postgres URL validation and pooling,
- the full identity lifecycle: registration, login, refresh-rotation reuse
  detection, logout revocation, password change, API keys, service challenges,
  key rotation, JWKS publication,
- email verification, resend invalidation and the unverified-login gate,
- password reset with immediate access-token revocation,
- email change, deletion/anonymization and address reuse,
- session listing, per-device revocation, sign-out-everywhere and ownership
  isolation,
- the same lifecycle over a real gRPC connection with interceptors.

---

## Deployment

- `services/auth/Dockerfile` — multi-stage, static, distroless, non-root.
- `deploy/compose/docker-compose.yml` — bundled Postgres, NATS, auth and OTLP
  collector.
- `deploy/compose/docker-compose.external-db.yml` — same stack against an
  external Postgres.
- `deploy/k8s/base/` — Kustomize base: Deployments, Services, HPA, PDB,
  read-only root filesystems, startup/liveness/readiness probes, Postgres and
  NATS development instances.

Build images per service (`docker build -f services/auth/Dockerfile .`) so each
service scales and ships independently.

---

## Continuous delivery

GitHub Actions run **only on the `production` branch**. `main` is the
development branch; promote a release by fast-forwarding or merging into
`production`:

```sh
git switch production
git merge --ff-only main
git push origin production
```

| Workflow | What it does |
|---|---|
| `.github/workflows/ci.yml` | gofmt, vet, Postgres-backed tests, race detector, golangci-lint, protobuf lint/breaking/generation checks |
| `.github/workflows/docker.yml` | builds `services/auth` for `linux/amd64` and `linux/arm64`, publishes it to GitHub Container Registry |

Published images:

```sh
docker pull ghcr.io/dotkext/dot-core/auth:latest
docker pull ghcr.io/dotkext/dot-core/auth:production
docker pull ghcr.io/dotkext/dot-core/auth:sha-<short>
```

The first publish creates a private GHCR package. Set the package visibility to
public in the repository's package settings if the image should be pullable
without authentication.

---

## Project layout

```
api/proto/              versioned contracts (the reusable API)
gen/                    generated Go bindings (committed)
pkg/
  auth/                 JWKS verification, interceptors, argon2id, denylist
  bootstrap/            service lifecycle: telemetry, servers, shutdown
  bus/                  NATS JetStream wrapper (traces, dedup, retries)
  config/               env loading and validation
  database/             Postgres opener with pooling and ent driver
  dbconfig/             client for runtime DSN retrieval from the master
  errors/               one domain error model ↔ gRPC statuses
  grpcx/                standard server/client with interceptor chain
  health/               liveness/readiness registry
  mail/                 SMTP mailer + dev log fallback
  migrate/              ent auto-migration + versioned SQL runner
  ratelimit/            token buckets for expensive endpoints
  serviceauth/          service-token client (challenge → cached token)
  telemetry/            slog + OpenTelemetry + Prometheus
  testing/              fixtures and Postgres integration helper
services/auth/          master identity provider
tools/newservice/       service scaffold generator
deploy/                 compose + k8s
```

---

## License

dot-core is dual-licensed:

- **Open source:** [GNU Affero General Public License v3.0](LICENSE),
  `AGPL-3.0-only`.
- **Commercial:** for organizations that cannot accept AGPL's network
  source-disclosure obligations. See [LICENSING.md](LICENSING.md).

Services that import `pkg/` are derivative works. Under AGPL they must be
released under AGPL-compatible terms or covered by a commercial license.
Contributions require a CLA so both licensing paths remain possible.

---

## Security notes and limits

- Only `dot-auth` handles credentials; other services never see passwords.
- Signing private keys are sealed (AES-256-GCM) with the deployment master key
  and stored centrally, so replicas share one keyset. Rotate the master key with
  a planned migration.
- Email tokens are 32 random bytes, stored only as SHA-256 hashes, single-use,
  TTL-bounded, and invalidate previous tokens of the same kind.
- Reset and resend requests always succeed, so account existence is not
  disclosed. Login failures spend comparable CPU for unknown accounts.
- Access-token revocation is immediate: sessions persist the issued `jti` and
  every destructive action broadcasts revocations over NATS.
- Account deletion anonymizes personal data and frees the email address;
  pseudonymous audit records remain for accountability.
- Provisioned database DSNs are sealed with the master key, never logged, and
  returned only to the calling service over authenticated gRPC. Use TLS/mTLS
  outside development.
- Development defaults (ephemeral master key, log mailer, published
  Postgres/NATS) are not production settings. Use managed Postgres, TLS SMTP,
  External Secrets and a real tracing backend.
- Service-to-service tokens rely on each service's private key staying private;
  add mTLS at the mesh layer for defense in depth.
