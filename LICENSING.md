# Licensing

`dot-core` is **dual-licensed**. The default license is open source; a paid
commercial license is available for organizations that cannot accept the
open-source obligations.

> This document explains the model in plain language. It is not legal advice.
> The binding terms are the [LICENSE](LICENSE) file and a signed commercial
> agreement.

## Open-source license: AGPL-3.0-only

The source is released under the **GNU Affero General Public License, version 3**
(`AGPL-3.0-only`). You may use, modify and distribute it under those terms.

What that means in practice:

- **Distribution** of binaries or container images requires making the
  Corresponding Source available under AGPL and preserving notices.
- **Network use (§13).** If you modify the software and let users interact with
  the modified version over a network, you must offer those users the
  Corresponding Source of your version, free of charge, from a network server.
- **Derivative works.** In Go, importing a package links it into your binary.
  Services that import `pkg/...` are therefore derivative works and must be
  licensed under AGPL-compatible terms.
- Running an **unmodified** copy as a service does not by itself add §13
  obligations, though distribution rules still apply.
- There is no warranty.

## Commercial license

A commercial license grants the right to use, modify, distribute and run
`dot-core` **without the AGPL obligations**, on negotiated terms. It is a
separate written agreement; nothing in this repository grants one.

Typical buyers:

- SaaS or hosted products that import the kernel and cannot publish source,
- proprietary products embedding `pkg/...`,
- organizations whose policy forbids AGPL dependencies.

A commercial license can cover an organization and its affiliates, with terms
for support, updates and indemnity defined in the agreement.

**Contact:** `sales@YOUR-DOMAIN` — replace this placeholder with your commercial
contact before publishing the repository.

## Which license applies?

| Use case | License |
|---|---|
| Evaluation, research, local development | AGPL (free) |
| Open-source project that can comply with AGPL | AGPL (free) |
| Proprietary or closed-source product importing the kernel | Commercial |
| Hosted service exposing a modified version without publishing source | Commercial |
| Internal-only use with no distribution or external users | AGPL is generally sufficient (see counsel) |
| Consulting or integration work for a client | Depends on what you deliver; commercial if the deliverable is proprietary |

If you distribute a product that merely *talks to* a separately deployed
`dot-auth` over gRPC and does not import AGPL code, the boundary is fact-specific;
discuss it with counsel.

## Contributions

To keep dual licensing possible, all contributors must grant the project owner
the rights needed to relicense their work. A **Contributor License Agreement
(CLA)** is required before a pull request can be merged. See
[CONTRIBUTING.md](CONTRIBUTING.md).

Without a CLA, the project could not offer commercial licenses covering
contributed code.

## Third-party components

Dependencies remain under their own licenses (ent, gRPC, pgx, OpenTelemetry,
Prometheus, and others are Apache-2.0, MIT or BSD). Their notices must be
preserved when distributing binaries; they do not change the license of
`dot-core` itself.

## Changing the license

Only the copyright holder can relicense the project. If the copyright holder
changes, update:

1. `NOTICE` and the copyright line in source headers,
2. this document and `README.md`,
3. the commercial agreement template.
