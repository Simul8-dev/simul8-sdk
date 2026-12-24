# Simul8:SDK - Business Requirements & Functionality

> Audience: product owners, business analysts, and anyone evaluating what
> Simul8:SDK **does for the business**. For architecture read `README.md`;
> for wire-level detail read `DESIGN.md`.

## 1. Business Purpose

- A single shared vocabulary for every simulator, so the operator console,
  the services, and any consumer speak the same words.
- One service skeleton reused by every simulator family, so the safety
  interlock and the audit evidence cannot drift between families.
- Lightweight contracts a consumer can adopt without the platform stack.

## 2. Business Scope

| Capability | What it does |
|---|---|
| Simulator vocabulary | Names the simulator, its family, its enabled state, its active scenario |
| Deterministic scenario contract | Carries a named script and refuses one that would read the wall clock or randomness |
| Run record | Carries what was sent, what was answered, the outcome, and when |
| Simulated marking | Every answer carries the simulated envelope |
| Admin surface builders | Builds the pages and tables the operator sees |
| Service skeleton | State, authentication, tenant context, scenario cache, run recorder, safety interlock, management endpoints |

## 3. Business Rules & Invariants

1. A scenario is deterministic; a non-deterministic script is refused at
   activation.
2. A disabled simulator refuses before any script runs.
3. Every recorded run produces an audit journal row in the same transaction.
4. The shared skeleton is the only implementation of the safety interlock.

## 4. Target-User Roles & Use Cases

| Persona | What they do with the SDK |
|---|---|
| Family-service developer | Builds a new simulator family on the shared skeleton |
| Console developer | Uses the contracts to render and drive the operator surface |
| Consumer developer | Adopts the vocabulary to talk to a simulator without the platform stack |

## 5. Acceptance Criteria

1. Every family service imports the runtime and gains the management surface
   without re-implementing it.
2. The contracts crate builds without the platform SDK.
3. The determinism check refuses a script carrying `now` or `random`.

## 6. Open Business Questions

- Whether contracts should be published as a standalone language-neutral
  artifact (OpenAPI/JSON Schema) for non-Rust consumers.
