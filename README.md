# simul8-sdk - the Simul8 namespace facade

One workspace carrying the Simul8 facade crate and its leaf crates.

| Crate | Role |
|---|---|
| `simul8` (`facade/`) | The namespace facade: `use simul8::{control, admin_ui, runtime}` |
| `simul8-contracts` (`crates/contracts/`) | The wire vocabulary: simulator, scenario, run, seeded-world, clock |
| `simul8-admin-ui` (`crates/admin-ui/`) | SDUI page builders for the operator surface |
| `simul8-runtime` (`crates/runtime/`) | The shared service skeleton every family service is built from |

The runtime crate is the only member that depends on the platform SDK (`sentin8`).
Contracts and admin-ui stay dependency-light so a consumer can adopt the
vocabulary without the platform stack.

See `../DESIGN.md` for the extension-level design.
