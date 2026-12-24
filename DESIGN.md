# Simul8:SDK - Detailed Design Document

## 1. Scope & Context

The Simul8 facade workspace. Every Simul8 service consumes this repository as
a single git-tag dependency and imports through the `simul8` namespace:

- `simul8::contracts` - the wire vocabulary (simulator, scenario, run, seeded
  world, clock, the simulated envelope, family enum).
- `simul8::admin_ui` - the SDUI page/resource builders the Dash renderer
  reads.
- `simul8::runtime` - the shared simulator service skeleton: state,
  certificate-first authentication, tenant-context transaction, scenario
  cache, run recorder, safety interlock, management endpoints.

The runtime crate is the only member that depends on the platform SDK
(`sentin8`); contracts and admin-ui stay dependency-light so a consumer can
adopt the vocabulary without pulling the platform stack.

## 2. Runtime architecture

```mermaid
graph TD
    FACADE["simul8 (facade)"]
    CONTRACTS["simul8-contracts"]
    ADMIN["simul8-admin-ui"]
    RUNTIME["simul8-runtime"]
    SENTIN8["sentin8 (platform SDK)"]

    FACADE --> CONTRACTS
    FACADE --> ADMIN
    FACADE --> RUNTIME
    RUNTIME --> CONTRACTS
    RUNTIME --> ADMIN
    RUNTIME --> SENTIN8
```

The runtime's management surface is shared by every family: `GET /v1/health`,
`GET /v1/simulators`, `POST /v1/simulators/{simulator}/enable|disable`,
`POST /v1/scenarios/{id}/activate`, `GET /v1/runs`, `POST /v1/reset`,
`GET /v1/admin/ui/{page}`, `GET /v1/admin/{resource}`. A family service
mounts these and adds its protocol endpoints.

## 3. Data contract

The family schema owns `simulators`, `scenarios`, `runs`, `seeds`, the
producer `outbox` and the `audit_journal`; the runtime queries those tables
by schema name from `SimulatorConfig::schema`. See `../DESIGN.md` §4 for the
relation diagram.

## 4. Invariants

1. The scenario cache is never populated on a protocol request path; it is
   filled at boot and after an activation.
2. A disabled simulator refuses through `ensure_enabled` before any script
   runs.
3. A scenario is validated deterministic before activation
   (`validate_deterministic`).
4. Every recorded run writes its audit journal row in the same transaction.
5. No `unsafe` code.
