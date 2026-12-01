# OpenSSL 开发者手册

## Layout

| Path | Responsibility |
|------|----------------|
| `projects/open-ssl.rs/crates/core` | Portable domain model, capability matrix, audit fields |
| `projects/open-ssl.rs/crates/napi` | Platform-neutral N-API surface over the `wae` facade |
| `projects/open-ssl.ts/packages/open-ssl` | Typed `OpenSSL` class over the native boundary, the `open-ssl` `bin` assembled with `@wae/commander`, and locales |
| `projects/open-ssl.ts/packages/open-ssl-ui` | VMZ page and design tokens. Staged into the package `dist/gui` |
| `projects/open-ssl.ts/packages/open-ssl-skills` | Agent skills with frontmatter and safety prerequisites |
| `projects/open-ssl.ts/packages/open-ssl-win32-x64` | First native platform package |
| `wae.config.ts` | Native targets, platform packages, TS/UI/skills steps, staging and release set |

## First run

```sh
npm install --global @wae/wae
pnpm install
```

Commit `pnpm-lock.yaml` and `Cargo.lock` before enabling CI. `check-typescript.yml` runs `pnpm install --frozen-lockfile`, so a missing lockfile fails the job by design.

## Build

```sh
pnpm run build         # wae build: native → TS → UI → skills → staging
pnpm run build:napi    # build one configured native target and stage it
pnpm run stage:napi    # restage an already built native artifact
pnpm run smoke:napi    # load the staged addon and verify capabilities
pnpm run check:rust    # fmt + clippy -D warnings + test
```

## Audit

Every exported N-API capability is wrapped at the boundary through `wae::audit` (`wae.audit/v0`). The domain supplies the capability id, the target count, the redacted target summary, and a stable error code. Actor, host, session, schema, timestamps, duration, and sanitisation stay in the shared facility. Do not add a second audit schema.
