# Contributing

Thanks for improving `dot-core`. The project is dual-licensed (AGPL-3.0-only or
a commercial license), so contributions need a signed **CLA** before merging.
Open an issue or contact the maintainer to receive it. Without a CLA the project
cannot offer commercial licenses covering your code.

## Workflow

1. Fork and create a topic branch.
2. Keep changes consistent with the surrounding code: one blessed
   implementation in `pkg/`, services contain only domain logic.
3. Run the checks below.
4. Open a pull request describing the behavior change and its tests.

## Checks

```sh
task db:up          # Postgres for database-backed tests
task fmt
task vet
task lint           # requires golangci-lint
task test:integration
```

The test suite skips database-backed tests when `DOT_TEST_POSTGRES_URL` is
unset; CI always provides Postgres.

## Contracts and generated code

- Contracts live in `api/proto`. Run `buf lint` and `buf generate`; commit the
  regenerated `gen/` output.
- The auth ent bindings are generated from `services/auth/ent/schema`; run
  `task ent` and commit the result.
- Never edit generated files by hand (`gen/`, `services/auth/ent/*` except
  `schema/` and `generate.go`).

## Source headers

Hand-written Go files start with:

```go
// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dotkext
```

Generated code is excluded.

## Adding a service

```sh
task new:service -- billing
```

Define the protobuf contract, register the generated server in `main.go`, and
put business logic in `internal/core` with transport adapters in
`internal/handler`.

## Commits

Use conventional commit subjects (`feat:`, `fix:`, `refactor:`, `test:`,
`build:`, `docs:`). Keep each commit buildable.
