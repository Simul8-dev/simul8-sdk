// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Simul8:SDK
// SPDX-License-Identifier: Apache-2.0

//! # simul8 - the Simul8 namespace facade
//!
//! Every Simul8 crate imports through this facade: a family service uses
//! `simul8::contracts::*` for the shared vocabulary, `simul8::admin_ui::*`
//! for the operator pages, and `simul8::runtime::*` for the service skeleton
//! (state, authentication, tenant context, scenario cache, run recorder, the
//! safety interlock).
//!
//! ```text
//! use simul8::contracts::{Scenario, SimulatorKind};
//! use simul8::runtime::{SimulatorState, SimulatorConfig};
//! ```
//!
//! See `../DESIGN.md` for the extension-level design.

#![deny(missing_docs)]

/// The shared wire vocabulary: simulator, scenario, run, seeded world, clock.
pub mod contracts {
    pub use simul8_contracts::*;
}

/// The SDUI page builders for the operator surface.
pub mod admin_ui {
    pub use simul8_admin_ui::*;
}

/// The shared simulator service skeleton every family service is built from.
pub mod runtime {
    pub use simul8_runtime::*;
}
