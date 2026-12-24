// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Simul8:SDK
// SPDX-License-Identifier: Apache-2.0

//! # Simul8 contracts
//!
//! The wire vocabulary every Simul8 service and the operator console speak:
//! the simulator registry, the deterministic scenario, the recorded run, the
//! seeded world, and the simulated clock.
//!
//! Contracts only: no SQL, no HTTP client, no platform stack - a consumer
//! adopts the vocabulary without any platform dependency.
//!
//! Design reference: `simul8/DESIGN.md` section 4 and the programme design of
//! record (`design/sentin8-simul8-simulators-design.md` sections 3-6).

#![deny(missing_docs)]

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// The stream family every Simul8 event rides.
pub const STREAM_FAMILY: &str = "simul8";

/// The envelope that marks every simulated response.
///
/// A consumer can always tell that a response came from a simulator, and
/// which simulator answered: no simulated response is indistinguishable from
/// a live one (`simul8/DESIGN.md` section 4.4).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SimulatedEnvelope {
    /// Always `true` - a field that exists so a decoder can assert on it.
    pub simulated: bool,
    /// The simulator that answered, e.g. `cards:iso8583`.
    pub simulator: String,
    /// The scenario that was played (when one was active).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scenario: Option<String>,
    /// The run record id (the message log row this answer produced).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<Uuid>,
}

impl SimulatedEnvelope {
    /// Build the envelope for one simulated answer.
    #[must_use]
    pub fn new(simulator: impl Into<String>, scenario: Option<String>, run_id: Option<Uuid>) -> Self {
        Self {
            simulated: true,
            simulator: simulator.into(),
            scenario,
            run_id,
        }
    }
}

/// One service family a simulator belongs to.
///
/// The family is the service boundary: `mobile` is `simul8:mobile`, `cards`
/// is `simul8:cards`. A single family owns every simulator whose wire
/// protocol it can share (`simul8/DESIGN.md` section 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SimulatorFamily {
    /// The control plane: scenarios, clock, seeds, run log.
    Control,
    /// GSM modem, SMSC, SMS aggregators.
    Mobile,
    /// HTTP SMTP relay and webhook receiver.
    Mail,
    /// APNs and FCM endpoints.
    Push,
    /// Upstream ACME CA and DNS provider API.
    Pki,
    /// Enterprise OIDC/SAML identity provider.
    Identity,
    /// Card network, card transaction, debit rail, wallet token service.
    Cards,
    /// Outbound payment schemes and bank rails.
    Payments,
    /// Identity verification, watchlist, collateral feed.
    Data,
    /// Market data venue feeds, FIX venue/broker, OUCH and venue data feeds.
    Markets,
    /// Clearing house / CCP, crypto custodian, regulatory reporting portals.
    Clearing,
    /// Open-finance data recipient (FDX v6 / OBL).
    Openbanking,
}

impl SimulatorFamily {
    /// The service-type form, e.g. `simul8:cards`.
    #[must_use]
    pub fn service_type(self) -> &'static str {
        match self {
            Self::Control => "simul8:control",
            Self::Mobile => "simul8:mobile",
            Self::Mail => "simul8:mail",
            Self::Push => "simul8:push",
            Self::Pki => "simul8:pki",
            Self::Identity => "simul8:identity",
            Self::Cards => "simul8:cards",
            Self::Payments => "simul8:payments",
            Self::Data => "simul8:data",
            Self::Markets => "simul8:markets",
            Self::Clearing => "simul8:clearing",
            Self::Openbanking => "simul8:openbanking",
        }
    }

    /// Parse the family from its wire word.
    #[must_use]
    pub fn parse(word: &str) -> Option<Self> {
        match word.trim().to_ascii_lowercase().as_str() {
            "control" => Some(Self::Control),
            "mobile" => Some(Self::Mobile),
            "mail" => Some(Self::Mail),
            "push" => Some(Self::Push),
            "pki" => Some(Self::Pki),
            "identity" => Some(Self::Identity),
            "cards" => Some(Self::Cards),
            "payments" => Some(Self::Payments),
            "data" => Some(Self::Data),
            "markets" => Some(Self::Markets),
            "clearing" => Some(Self::Clearing),
            "openbanking" => Some(Self::Openbanking),
            _ => None,
        }
    }
}

/// One simulator's enabled state in one environment.
///
/// A simulator answers only where `enabled` is true: the safety interlock
/// (`simul8/DESIGN.md` section 4.4, invariant 2).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SimulatorRecord {
    /// Row id.
    pub id: Uuid,
    /// The owning environment (the sole tenant key).
    pub env_id: Uuid,
    /// The family the simulator belongs to.
    pub family: SimulatorFamily,
    /// The simulator id, e.g. `iso8583`.
    pub simulator: String,
    /// Whether the simulator answers in this environment.
    pub enabled: bool,
    /// The scenario currently active for this simulator, when any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_scenario: Option<String>,
}

/// One deterministic scenario: a named script a simulator plays.
///
/// The script is opaque to the control plane - each family interprets its
/// own script shape - but its identity, its simulator, and its name are
/// shared so the operator surface is uniform.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Scenario {
    /// Row id.
    pub id: Uuid,
    /// The family the scenario belongs to.
    pub family: SimulatorFamily,
    /// The simulator the scenario drives.
    pub simulator: String,
    /// The scenario name the operator selects.
    pub name: String,
    /// Human-readable description of what the scenario plays.
    #[serde(default)]
    pub description: String,
    /// The script itself, interpreted by the family's scenario engine.
    pub script: serde_json::Value,
}

/// One recorded simulated interaction (the message log row).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RunRecord {
    /// Row id.
    pub id: Uuid,
    /// The owning environment.
    pub env_id: Uuid,
    /// The simulator that answered.
    pub simulator: String,
    /// The scenario that was played.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scenario: Option<String>,
    /// What the consuming service sent.
    pub request: serde_json::Value,
    /// What the simulator answered.
    pub response: serde_json::Value,
    /// The outcome word the simulator chose (e.g. `approved`, `declined`).
    pub outcome: String,
    /// When the interaction was recorded.
    pub created_at: DateTime<Utc>,
}

/// A request to activate a scenario for one simulator in one environment.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActivateScenarioRequest {
    /// The family the simulator belongs to.
    pub family: SimulatorFamily,
    /// The simulator id.
    pub simulator: String,
    /// The scenario name to activate.
    pub scenario: String,
}

/// The simulated clock of one environment.
///
/// A simulator that plays time reads this clock, never the wall clock: a
/// deferred status report, a settlement window, or a daily feed fires when
/// the operator advances simulated time (`simul8/DESIGN.md` section 4.2).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SimulatedClock {
    /// The owning environment.
    pub env_id: Uuid,
    /// The instantaneous simulated time.
    pub simulated_now: DateTime<Utc>,
    /// How far simulated time has been moved from the wall clock, in seconds.
    pub offset_seconds: i64,
}

/// A request to advance simulated time.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdvanceClockRequest {
    /// The number of seconds to move simulated time forward.
    pub seconds: i64,
}

/// One seeded-world row: a synthetic entity belonging to an environment.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SeedRecord {
    /// Row id.
    pub id: Uuid,
    /// The owning environment.
    pub env_id: Uuid,
    /// What kind of seed this is (e.g. `cardholder`, `card`, `phone`).
    pub kind: String,
    /// The row's fields.
    pub row: serde_json::Value,
}

/// One environment's opt-in for one simulator family (design §4.5).
///
/// An environment adopts a simulator by configuring it the same way it
/// configures the real outside party: the same provider configuration shape,
/// plus the enable switch. An environment with no record uses the real party
/// or fails exactly as today.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProviderConfig {
    /// The owning environment.
    pub env_id: Uuid,
    /// The simulator family the record applies to.
    pub family: SimulatorFamily,
    /// The provider kind configured (e.g. `twilio`, `apns`, `acme_upstream`).
    pub provider_kind: String,
    /// The provider configuration the operator entered - the same shape the
    /// environment already configures for the real provider.
    pub provider_config: serde_json::Value,
    /// Whether the simulator answers for this family in this environment.
    pub enabled: bool,
}

impl ProviderConfig {
    /// Whether the environment has opted in and the simulator should answer.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.enabled
    }
}

/// One provider-config row a family declares: the shape and the destination
/// the environment must configure for the real outside party, so the operator
/// form is declared by the family and never hardcoded in a console.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProviderConfigDeclaration {
    /// The provider kind the environment configures (e.g. `twilio`, `apns`).
    pub provider_kind: String,
    /// The configuration keys the provider row carries.
    pub config_keys: Vec<String>,
    /// The destination the operator points at the simulator's endpoint
    /// (e.g. `post.gateways.gateway_url`, `push.providers.config.host`).
    pub target: String,
    /// A one-line description of what the environment is configuring.
    pub description: String,
}

/// The error a simulator answers when it is not enabled in the environment.
///
/// A disabled simulator refuses rather than pretending to succeed
/// (`simul8/DESIGN.md` section 4.4, invariant 2).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SimulatorDisabled {
    /// Always `true` - a decoder can assert on it.
    pub simulated: bool,
    /// The simulator that refused.
    pub simulator: String,
    /// The machine-readable reason.
    pub error: String,
}

impl SimulatorDisabled {
    /// Build the refusal for a disabled simulator.
    #[must_use]
    pub fn for_simulator(simulator: impl Into<String>) -> Self {
        Self {
            simulated: true,
            simulator: simulator.into(),
            error: "simulator_disabled".to_string(),
        }
    }
}

/// Validate a scenario script is deterministic by shape: a script may carry
/// data and named outcomes, never a `now` or a random seed key.
///
/// This is the contract check the control plane applies before a scenario can
/// be activated, so a script that would read the wall clock or randomness is
/// refused at the gate rather than discovered as a flaky outcome.
///
/// # Errors
///
/// Returns the first offending key path, e.g. `steps[0].now`.
pub fn validate_deterministic(script: &serde_json::Value) -> Result<(), String> {
    fn walk(value: &serde_json::Value, path: &str) -> Result<(), String> {
        match value {
            serde_json::Value::Object(map) => {
                for (key, child) in map {
                    let lower = key.to_ascii_lowercase();
                    if lower == "now" || lower == "random" || lower == "random_seed" {
                        return Err(format!("{path}.{key}"));
                    }
                    walk(child, &format!("{path}.{key}"))?;
                }
                Ok(())
            }
            serde_json::Value::Array(items) => {
                for (i, child) in items.iter().enumerate() {
                    walk(child, &format!("{path}[{i}]"))?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
    walk(script, "script")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn family_round_trips() {
        for f in ["control", "mobile", "mail", "push", "pki", "identity", "cards", "payments", "data", "markets", "clearing", "openbanking"] {
            let parsed = SimulatorFamily::parse(f).expect("family parses");
            assert_eq!(parsed.service_type(), format!("simul8:{f}"));
        }
        assert!(SimulatorFamily::parse("unknown").is_none());
    }

    #[test]
    fn deterministic_check_refuses_clock_and_randomness() {
        assert!(validate_deterministic(&serde_json::json!({"steps": [{"outcome": "approve"}]})).is_ok());
        assert_eq!(
            validate_deterministic(&serde_json::json!({"steps": [{"now": "x"}]})).unwrap_err(),
            "script.steps[0].now"
        );
        assert_eq!(
            validate_deterministic(&serde_json::json!({"random_seed": 1})).unwrap_err(),
            "script.random_seed"
        );
    }
}
