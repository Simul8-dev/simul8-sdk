// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Simul8:SDK
// SPDX-License-Identifier: Apache-2.0

//! # Simul8 shared simulator runtime
//!
//! Every Simul8 family service is built from the same skeleton: a state
//! struct, certificate-first authentication, the tenant-context transaction,
//! the scenario cache fed by MemBus, the run recorder, the safety interlock,
//! and the operator's management endpoints (simulators, scenarios, runs,
//! enable/disable, reset, admin UI).
//!
//! **The management surface is operator-only.** No consuming service calls it.
//! A simulator stands in at the outside party's own address and protocol; the
//! only callers of these endpoints are the Simul8 console and Sentin8:Dash,
//! through Sentin8:BFF.
//!
//! The family service supplies its protocol handlers, its scene scripts, and
//! its registration data - the skeleton itself lives here so it is written
//! once and cannot drift between services.
//!
//! Design reference: `simul8/DESIGN.md` section 2.1 and section 4.

#![deny(missing_docs)]

use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::Deserialize;
use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;

use simul8_contracts::{
    ActivateScenarioRequest, ProviderConfig, RunRecord, Scenario, SimulatorFamily, SimulatorRecord,
    STREAM_FAMILY,
};

// ── Configuration ──────────────────────────────────────────────────────────

/// One family service's static configuration.
#[derive(Debug, Clone)]
pub struct SimulatorConfig {
    /// The canonical colon identity, e.g. `simul8:mobile`.
    pub service_type: &'static str,
    /// The family enum.
    pub family: SimulatorFamily,
    /// The simulator ids this family owns, e.g. `["gsm-modem", "smsc"]`.
    pub simulators: &'static [&'static str],
    /// The schema this family owns (e.g. `controls`, `mobile`).
    pub schema: &'static str,
    /// The provider-config rows this family declares: what the environment
    /// must configure for the real outside party (design §4.5(c)).
    pub provider_declarations: Vec<simul8_contracts::ProviderConfigDeclaration>,
}

impl SimulatorConfig {
    /// Build the config for a family service.
    #[must_use]
    pub fn new(
        service_type: &'static str,
        family: SimulatorFamily,
        simulators: &'static [&'static str],
        schema: &'static str,
    ) -> Self {
        Self {
            service_type,
            family,
            simulators,
            schema,
            provider_declarations: Vec::new(),
        }
    }

    /// Declare a provider-config row this family needs the environment to
    /// configure (design §4.5(c)). The operator form renders from these.
    #[must_use]
    pub fn declaring(mut self, declaration: simul8_contracts::ProviderConfigDeclaration) -> Self {
        self.provider_declarations.push(declaration);
        self
    }
}

// ── State ──────────────────────────────────────────────────────────────────

/// The shared service state every family service uses.
#[derive(Clone)]
pub struct SimulatorState {
    /// The family service configuration.
    pub config: Arc<SimulatorConfig>,
    /// The capped pool, owned by the shell.
    pub pool: PgPool,
    /// The shell config, for token verification.
    pub shell_config: Arc<sentin8::shell::ShellConfig>,
    /// The workload registry for the certificate-first path.
    pub workload_registry: sentin8::auth::workload_registry::WorkloadMap,
    /// The Shield policy engine.
    pub policy: Arc<sentin8::shield::PolicyEngine>,
    /// The shared policy admin surface.
    pub admin: sentin8::shield::admin::SharedAdminState,
    /// The scenario cache, refreshed on activation (never on the request path).
    pub scenarios: Arc<tokio::sync::RwLock<HashMap<(Uuid, String), Scenario>>>,
    /// The per-environment opt-in cache (design §4.5), refreshed from the
    /// control plane - never a network call on the protocol request path.
    pub opt_ins: Arc<tokio::sync::RwLock<HashMap<Uuid, ProviderConfig>>>,
}

impl sentin8::shield::admin::HasPolicyAdmin for SimulatorState {
    fn policy_admin(&self) -> &sentin8::shield::admin::SharedAdminState {
        &self.admin
    }
}

/// A family service's state, exposing the shared simulator runtime.
///
/// A family that needs its own state (a modem, a listener handle) keeps it in
/// its own struct and implements this trait; the shared management handlers
/// are generic over it, the same way the Shield admin handlers are generic
/// over [`sentin8::shield::admin::HasPolicyAdmin`].
pub trait HasSimulatorState {
    /// The shared simulator runtime state.
    fn simulator_state(&self) -> &SimulatorState;
}

impl HasSimulatorState for SimulatorState {
    fn simulator_state(&self) -> &SimulatorState {
        self
    }
}

// ── Authentication and tenant resolution ───────────────────────────────────

/// Verify the caller: certificate first (platform machine identity), bearer
/// token second.
///
/// A failed certificate identity never falls back to the bearer path - the
/// workload could not authenticate, and a fallback would only produce a
/// confusing 401 later.
///
/// # Errors
///
/// 401 when neither path authenticates, and when a certificate workload is
/// not enrolled or is disabled.
pub async fn verify_caller(
    registry: &sentin8::auth::workload_registry::WorkloadMap,
    shell_config: &sentin8::shell::ShellConfig,
    headers: &HeaderMap,
) -> Result<sentin8::auth::client::AuthContext, (StatusCode, String)> {
    let subject = headers
        .get("x-sentin8-client-cert-subject")
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty());

    let Some(subject) = subject else {
        return sentin8::shell::verify_token(shell_config, headers).await;
    };
    let Some(workload) = subject.strip_prefix("m2m-").filter(|w| !w.is_empty()) else {
        return Err((
            StatusCode::UNAUTHORIZED,
            format!("certificate CN '{subject}' is not a platform workload identity"),
        ));
    };
    let Some(rec) = registry.get(workload).await else {
        return Err((
            StatusCode::UNAUTHORIZED,
            format!("workload '{workload}' is not enrolled"),
        ));
    };
    if !rec.enabled {
        return Err((
            StatusCode::UNAUTHORIZED,
            format!("workload '{workload}' is disabled"),
        ));
    }

    let identity = sentin8::auth::client::WorkloadIdentity {
        workload: workload.to_string(),
        scopes: rec.scopes.clone(),
        vertical: Some(rec.vertical.clone()),
        service_type: Some(rec.service_type.clone()),
        thumbprint: headers
            .get("x-sentin8-client-cert-thumbprint")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string(),
    };
    Ok(sentin8::auth::client::AuthContext::from_workload(identity, None))
}

/// Resolve the target environment for a request.
///
/// A certificate-authenticated platform workload may name a tenant through
/// `x-sentin8-target-env-id` (the platform tenancy contract); a bearer caller
/// is confined to the token's own environment.
///
/// # Errors
///
/// 400 when a workload supplies a malformed target environment id.
pub fn resolve_env(
    headers: &HeaderMap,
    a: &sentin8::auth::client::AuthContext,
) -> Result<Uuid, (StatusCode, String)> {
    if a.workload.is_some() {
        if let Some(env) = headers
            .get("x-sentin8-target-env-id")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Uuid::parse_str(env).map_err(|_| {
                (
                    StatusCode::BAD_REQUEST,
                    "x-sentin8-target-env-id is not a UUID".to_string(),
                )
            });
        }
    }
    Ok(a.env_id())
}

/// Begin a transaction with the tenant RLS context set on the same
/// connection (the context is transaction-local - `simul8/DESIGN.md` §5).
///
/// # Errors
///
/// Propagates a database failure.
pub async fn begin_tenant_tx(
    pool: &PgPool,
    env_id: Uuid,
) -> Result<sqlx::Transaction<'static, sqlx::Postgres>, (StatusCode, String)> {
    let mut tx = pool.begin().await.map_err(db_err)?;
    sqlx::query("SELECT sentin8_set_tenant_context($1)")
        .bind(env_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    Ok(tx)
}

/// Map a database error to an HTTP error (the cause is logged, not dropped).
pub fn db_err(e: sqlx::Error) -> (StatusCode, String) {
    tracing::error!(error = %e, "simul8 database error");
    (StatusCode::INTERNAL_SERVER_ERROR, "database error".to_string())
}

/// Map an outbox error to an HTTP error (the cause is logged, not dropped).
pub fn outbox_err(e: sentin8::bus::outbox::OutboxError) -> (StatusCode, String) {
    tracing::error!(error = %e, "simul8 outbox error");
    (StatusCode::INTERNAL_SERVER_ERROR, "outbox error".to_string())
}

// ── Safety interlock and scenario cache ────────────────────────────────────

/// Refuse an interaction when the simulator is not enabled in the environment.
///
/// A disabled simulator refuses with a typed 503 and never pretends to
/// succeed (`simul8/DESIGN.md` §4.4, invariant 2).
///
/// # Errors
///
/// 503 with `simulator_disabled` when the simulator is not enabled.
pub async fn ensure_enabled(
    state: &SimulatorState,
    env_id: Uuid,
    simulator: &str,
) -> Result<(), (StatusCode, String)> {
    let mut tx = begin_tenant_tx(&state.pool, env_id).await?;
    let enabled: Option<bool> = sqlx::query_scalar(&format!(
        "SELECT enabled FROM {}.simulators WHERE env_id = $1 AND simulator = $2",
        state.config.schema
    ))
    .bind(env_id)
    .bind(simulator)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_err)?;
    let _ = tx.commit().await;

    if enabled.unwrap_or(false) {
        Ok(())
    } else {
        Err((
            StatusCode::SERVICE_UNAVAILABLE,
            format!("simulator_disabled: {simulator} is not enabled in this environment"),
        ))
    }
}

/// The safety interlock for a protocol endpoint (design §4.4, invariant 2).
///
/// A simulator answers **only** where an operator enabled it for the
/// environment AND the environment opted in by configuring it. Otherwise it
/// refuses with 503 `simulator_disabled` rather than pretending to succeed,
/// so an environment that configures no simulator uses the real outside party
/// or fails exactly as it does today.
///
/// # Errors
///
/// 503 with `simulator_disabled` when the environment has not opted in or the
/// simulator is disabled.
pub async fn gate_protocol(
    state: &SimulatorState,
    env_id: Option<Uuid>,
    headers: &HeaderMap,
    simulator: &str,
) -> Result<Uuid, (StatusCode, String)> {
    // Resolve the tenant from the static protocol environment or the
    // Sentin8:TLS-injected header. No tenant = fail closed, never fail open.
    let env = env_id
        .or_else(|| {
            headers
                .get("x-sentin8-env-id")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| Uuid::parse_str(s.trim()).ok())
        })
        .ok_or((
            StatusCode::SERVICE_UNAVAILABLE,
            format!("simulator_disabled: no tenant context for this request ({simulator})"),
        ))?;
    // The family's own `{schema}.simulators` row is the opt-in record the
    // interlock trusts: the operator's adopt (`POST /v1/provider-config`)
    // writes it, and `enabled` is the switch. No row, or `enabled = false` -
    // the simulator refuses with `simulator_disabled` (design 4.5, invariant 2).
    ensure_enabled(state, env, simulator).await?;
    Ok(env)
}

/// The scenario currently active for one simulator in one environment.
///
/// Reads the cache first; the cache is filled at boot and refreshed when
/// `simul8:control` activates a scenario, so this is never a network call on
/// the request path.
pub async fn active_scenario(
    state: &SimulatorState,
    env_id: Uuid,
    simulator: &str,
) -> Option<Scenario> {
    state
        .scenarios
        .read()
        .await
        .get(&(env_id, simulator.to_string()))
        .cloned()
}

/// Refresh one entry of the scenario cache from the database.
///
/// Called at boot and after a scenario activation; the control plane is never
/// on the request path.
///
/// # Errors
///
/// Propagates a database failure or an unknown-family error.
pub async fn refresh_scenario_cache(
    state: &SimulatorState,
    env_id: Uuid,
    simulator: &str,
) -> Result<(), (StatusCode, String)> {
    let mut tx = begin_tenant_tx(&state.pool, env_id).await?;
    let row: Option<(Uuid, String, String, String, Value)> = sqlx::query_as(&format!(
        "SELECT id, family, simulator, name, script FROM {}.scenarios \
         WHERE env_id = $1 AND simulator = $2 AND active = true \
         ORDER BY activated_at DESC NULLS LAST LIMIT 1",
        state.config.schema
    ))
    .bind(env_id)
    .bind(simulator)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_err)?;
    let _ = tx.commit().await;

    let mut cache = state.scenarios.write().await;
    match row {
        Some((id, family, simulator, name, script)) => {
            let parsed_family = SimulatorFamily::parse(&family).unwrap_or(state.config.family);
            cache.insert(
                (env_id, simulator.clone()),
                Scenario {
                    id,
                    family: parsed_family,
                    simulator,
                    name,
                    description: String::new(),
                    script,
                },
            );
        }
        None => {
            cache.remove(&(env_id, simulator.to_string()));
        }
    }
    Ok(())
}

// ── Run recording and audit ────────────────────────────────────────────────

/// Record one simulated interaction (the message log row) in the family's
/// schema and journal it.
///
/// The row is the evidence that a simulated answer happened, and it is always
/// written - `simul8/DESIGN.md` §4.4, invariant 3.
///
/// # Errors
///
/// Propagates a database failure.
pub async fn record_run(
    state: &SimulatorState,
    env_id: Uuid,
    simulator: &str,
    scenario: Option<String>,
    request: &Value,
    response: &Value,
    outcome: &str,
) -> Result<Uuid, (StatusCode, String)> {
    let mut tx = begin_tenant_tx(&state.pool, env_id).await?;
    let id: Uuid = sqlx::query_scalar(&format!(
        "INSERT INTO {}.runs (env_id, simulator, scenario, request, response, outcome) \
         VALUES ($1, $2, $3, $4, $5, $6) RETURNING id",
        state.config.schema
    ))
    .bind(env_id)
    .bind(simulator)
    .bind(&scenario)
    .bind(request)
    .bind(response)
    .bind(outcome)
    .fetch_one(&mut *tx)
    .await
    .map_err(db_err)?;

    let _ = sqlx::query(&format!(
        "INSERT INTO {}.audit_journal (env_id, action, target_resource_type, \
         target_resource_id, details) VALUES ($1, $2, $3, $4, $5)",
        state.config.schema
    ))
    .bind(env_id)
    .bind(format!("{}:simulated", state.config.service_type))
    .bind("run")
    .bind(id.to_string())
    .bind(serde_json::json!({
        "simulator": simulator,
        "scenario": scenario,
        "outcome": outcome,
    }))
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    tx.commit().await.map_err(db_err)?;
    Ok(id)
}

// ── Per-environment opt-in (design §4.5) ───────────────────────────────────

/// The environment's opt-in for this family, from the cache.
///
/// `None` means the environment never configured this simulator: it reaches
/// the real outside party or fails exactly as it does today.
pub async fn opt_in(state: &SimulatorState, env_id: Uuid) -> Option<ProviderConfig> {
    state.opt_ins.read().await.get(&env_id).cloned()
}

/// The environment's provider configuration when it has opted in AND enabled
/// the simulator. `None` otherwise - the simulator does not answer.
pub async fn active_opt_in(state: &SimulatorState, env_id: Uuid) -> Option<ProviderConfig> {
    opt_in(state, env_id).await.filter(ProviderConfig::is_active)
}

/// Load this service's protocol-environment opt-in at boot (design §4.5).
///
/// A family's protocol endpoints answer for the protocol environment
/// (`SIMUL8_{FAMILY}_ENV_ID`); the cache holds the opt-in this family's
/// `GET /v1/provider-config` and console read. A control-plane outage at boot
/// is logged, never fatal: the family's enabled rows are the gate authority.
pub async fn boot_load_opt_in(state: &SimulatorState, env_id: Option<Uuid>) {
    let env_id = env_id.unwrap_or_else(|| own_env_id(state.config.service_type));
    if let Err((status, msg)) = refresh_opt_in(state, env_id).await {
        tracing::warn!(%status, %msg, "simul8: opt-in not loaded at boot (control plane unreachable)");
    }
    spawn_opt_in_watcher(state.clone(), Some(env_id));
}

/// The tenant environment this process answers for, resolved the way MemBus
/// does (`{SERVICE_SLUG_UPPER}_ENV_ID` -> `SENTIN8_ENV_ID` ->
/// `sentin8_config::SYSTEM_ENV_ID`).
///
/// A family service is enrolled into the environment it serves, so the
/// fallback chain keeps the opt-in load working whether the deployment names
/// the service's own variable or only the platform-wide one.
pub fn own_env_id(service_type: &str) -> Uuid {
    let slug = service_type.to_ascii_uppercase().replace([':', '-'], "_");
    let raw = std::env::var(format!("{slug}_ENV_ID"))
        .or_else(|_| std::env::var("SENTIN8_ENV_ID"))
        .unwrap_or_else(|_| sentin8::config::SYSTEM_ENV_ID.to_string());
    Uuid::parse_str(raw.trim()).unwrap_or(sentin8::config::SYSTEM_ENV_ID)
}

/// The consumer group the opt-in watcher reads under.
const OPT_IN_CONSUMER_GROUP: &str = "simul8-optin";

/// Spawn the opt-in watcher (design §4.5): a direct Bus consumer on the
/// `simul8` stream family that reloads this environment's opt-in cache when
/// the control plane publishes `simul8:control:provider:configured`.
///
/// The enabled rows remain the gate authority; this keeps the display cache
/// (`opt_in`/`active_opt_in`) in step with the control record. Best effort:
/// a Bus outage or an unminted certificate only delays the cache refresh.
pub fn spawn_opt_in_watcher(state: SimulatorState, env_id: Option<Uuid>) {
    let Some(env_id) = env_id else {
        return;
    };
    let bus_url = state.shell_config.sentin8_bus_url.clone();
    let auth_issuer = state.shell_config.sentin8_auth_issuer.clone();
    let service = state.config.service_type.to_string();
    tokio::spawn(async move {
        // BOOTDEAD-1: resolve the cert-presenting client inside the loop - a
        // fresh boot can reach this before Acme has minted the identity.
        let bus = loop {
            match sentin8::bus::client::BusClient::for_workload(&bus_url, &auth_issuer, &service).await {
                Ok(b) => break b,
                Err(e) => {
                    tracing::debug!(error = %e, %service, "simul8: opt-in watcher certificate not ready yet");
                    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                }
            }
        };
        loop {
            opt_in_sse_epoch(&bus, &state, env_id).await;
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        }
    });
}

/// One SSE epoch for the opt-in watcher: read the `simul8` family and reload
/// the cache on a `provider:configured` change for this family.
async fn opt_in_sse_epoch(
    bus: &sentin8::bus::client::BusClient,
    state: &SimulatorState,
    env_id: Uuid,
) {
    use futures_util::StreamExt;
    // The stream is ENV-SCOPED on the bus (`bus:{env}:simul8`): declaring the
    // tenant env is what makes the environment's control-plane events visible.
    // A consumer without the declaration reads its producing env's stream and
    // never sees a tenant's provider:configured (the same tenancy the per-env
    // fan-out already enforces).
    let resp = match bus
        .sse_consume_env(STREAM_FAMILY, OPT_IN_CONSUMER_GROUP, Some(env_id))
        .await
    {
        Ok(r) => r,
        Err(e) => {
            tracing::debug!(error = %e, "simul8: opt-in watcher SSE unavailable; retrying");
            return;
        }
    };
    let mut stream = resp.bytes_stream();
    let mut buffer = String::new();
    let family = serde_json::to_string(&state.config.family)
        .unwrap_or_default()
        .trim_matches('"')
        .to_string();
    while let Some(chunk_result) = stream.next().await {
        let chunk = match chunk_result {
            Ok(c) => c,
            Err(e) => {
                tracing::debug!(error = %e, "simul8: opt-in watcher stream error; reconnecting");
                return;
            }
        };
        buffer.push_str(&String::from_utf8_lossy(&chunk));
        while let Some(pos) = buffer.find("\n\n") {
            let event_text = buffer[..pos].to_string();
            buffer = buffer[pos + 2..].to_string();
            let Some(data_line) = event_text.lines().find_map(|l| l.strip_prefix("data: ")) else {
                continue;
            };
            let msg: Value = match serde_json::from_str(data_line) {
                Ok(v) => v,
                Err(_) => continue,
            };
            let hit = provider_event_is_ours(
                msg["event_type"].as_str().unwrap_or(""),
                msg["payload"]["family"].as_str(),
                &family,
            );
            if hit {
                // The control record is the operator surface; the family's own
                // enabled row is the gate authority. Carry the operator's
                // switch across onto the rows this family gates.
                if let Some(enabled) = msg["payload"]["enabled"].as_bool() {
                    if let Err((status, m)) =
                        set_family_enabled(state, env_id, enabled, true).await
                    {
                        tracing::debug!(%status, %m, "simul8: opt-in switch after provider:configured");
                    }
                }
                if let Err((status, m)) = refresh_opt_in(state, env_id).await {
                    tracing::debug!(%status, %m, "simul8: opt-in refresh after provider:configured");
                }
            }
            let message_id = msg["message_id"].as_str().unwrap_or("");
            let _ = bus
                .ack_env(STREAM_FAMILY, OPT_IN_CONSUMER_GROUP, message_id, Some(env_id))
                .await;
        }
    }
}

/// Refresh this environment's opt-in from the control plane and cache it.
///
/// Called at boot and on a provider-config change. The control plane is not
/// on the protocol request path: the cached record is what the handler reads.
///
/// # Errors
///
/// 502 when the control plane is unreachable, or a database failure.
pub async fn refresh_opt_in(
    state: &SimulatorState,
    env_id: Uuid,
) -> Result<Option<ProviderConfig>, (StatusCode, String)> {
    let base = sentin8::config::Sentin8Config::from_env()
        .platform_service_url(&state.pool, "simul8:control")
        .await;
    if base.trim().is_empty() {
        return Err((
            StatusCode::BAD_GATEWAY,
            "simul8:control is not enrolled in this environment".to_string(),
        ));
    }

    // Present this service's workload certificate: the control plane answers
    // the fleet's own management API only to an enrolled workload.
    let cert = sentin8::auth::m2m::ensure_workload_certificate(
        &state.shell_config.sentin8_auth_issuer,
        state.config.service_type,
        &sentin8::auth::m2m::platform_ca_path(),
    )
    .await
    .map_err(|e| (StatusCode::BAD_GATEWAY, format!("workload certificate: {e}")))?;
    let mtls = sentin8::middleware::mtls::MtlsConfig::new(&cert.ca_cert_path, &cert.cert_path, &cert.key_path);
    let client = sentin8::middleware::mtls::build_mtls_client(&mtls)
        .map_err(|e| (StatusCode::BAD_GATEWAY, format!("mTLS client: {e}")))?;

    let resp = client
        .get(format!("{base}/v1/provider-configs"))
        .header("x-sentin8-target-env-id", env_id.to_string())
        .send()
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, format!("control plane: {e}")))?;
    let status = resp.status();
    if !status.is_success() {
        return Err((
            StatusCode::BAD_GATEWAY,
            format!("control plane refused the opt-in read: {status}"),
        ));
    }
    let rows: Vec<Value> = resp
        .json()
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, format!("control plane response: {e}")))?;

    let wanted = serde_json::to_string(&state.config.family)
        .unwrap_or_default()
        .trim_matches('"')
        .to_string();
    let row = rows.into_iter().find(|row| {
        row.get("family")
            .and_then(|f| f.as_str())
            .map(|f| f == wanted)
            .unwrap_or(false)
    });

    let parsed = match row {
        Some(row) => Some(ProviderConfig {
            env_id,
            family: state.config.family,
            provider_kind: row
                .get("provider_kind")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
            provider_config: row.get("provider_config").cloned().unwrap_or(Value::Null),
            enabled: row.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false),
        }),
        None => None,
    };

    // The control-plane record is the operator's opt-in surface; when it
    // exists its switch is authoritative for the family's gate rows. No record
    // leaves the family's own rows untouched (the family endpoint owns them).
    if let Some(cfg) = &parsed {
        set_family_enabled(state, env_id, cfg.enabled, false).await?;
    }

    let mut cache = state.opt_ins.write().await;
    match &parsed {
        Some(cfg) => {
            cache.insert(env_id, cfg.clone());
        }
        None => {
            cache.remove(&env_id);
        }
    }
    Ok(parsed)
}

/// Whether a Bus message is this family's opt-in change: a
/// `simul8:control:provider:configured` whose payload names the family.
fn provider_event_is_ours(event_type: &str, payload_family: Option<&str>, ours: &str) -> bool {
    event_type == "simul8:control:provider:configured" && payload_family == Some(ours)
}

/// The `ON CONFLICT` clause for a gate-row write: an explicit operator switch
/// rewrites existing rows, a boot-time sync only seeds missing ones.
fn opt_in_conflict_clause(overwrite: bool) -> &'static str {
    if overwrite {
        "DO UPDATE SET enabled = EXCLUDED.enabled, updated_at = now()"
    } else {
        "DO NOTHING"
    }
}

/// Set every simulator id this family owns to `enabled` in
/// `{schema}.simulators`, under the tenant's RLS context.
///
/// The operator's switch lives on the control-plane record and is published as
/// `simul8:control:provider:configured`; the interlock reads the family's own
/// row, so this carries the switch onto the rows this family gates. Idempotent:
/// a row is created when the environment has none yet.
async fn set_family_enabled(
    state: &SimulatorState,
    env_id: Uuid,
    enabled: bool,
    overwrite: bool,
) -> Result<(), (StatusCode, String)> {
    let family = state.config.family.service_type().to_string();
    let mut tx = begin_tenant_tx(&state.pool, env_id).await?;
    // An explicit operator switch (`overwrite`) rewrites every row this family
    // gates. A boot-time sync only seeds missing rows, so a per-simulator
    // enable/disable made on the family survives a restart.
    let on_conflict = opt_in_conflict_clause(overwrite);
    for simulator in state.config.simulators {
        sqlx::query(&format!(
            "INSERT INTO {}.simulators (env_id, family, simulator, enabled) \
             VALUES ($1, $2, $3, $4) \
             ON CONFLICT (env_id, simulator) {}",
            state.config.schema, on_conflict
        ))
        .bind(env_id)
        .bind(&family)
        .bind(*simulator)
        .bind(enabled)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    }
    tx.commit().await.map_err(db_err)?;
    Ok(())
}

// ── Management surface (shared by every family) ────────────────────────────

/// Query parameter: target environment for a cross-env management read.
#[derive(Debug, Deserialize, Default, utoipa::IntoParams, utoipa::ToSchema)]
pub struct TargetEnvQuery {
    /// Target environment for a cross-env read.
    #[serde(default)]
    pub target_env_id: Option<String>,
}

/// `GET /v1/health` - liveness probe.
///
/// # Errors
///
/// None; returns the live shape.
pub async fn health() -> Json<Value> {
    Json(serde_json::json!({
        "status": "ok",
        "service": "simul8",
        "version": sentin8::build_info::id(),
        "build": sentin8::build_info::build_hash(),
    }))
}

/// `GET /v1/simulators` - the family's simulators and their enabled state.
///
/// # Errors
///
/// 401 unauthenticated, 403 missing scope, 502 database failure.
pub async fn list_simulators<S: HasSimulatorState>(
    State(st): State<S>,
    headers: HeaderMap,
    Query(q): Query<TargetEnvQuery>,
) -> Result<Json<Vec<SimulatorRecord>>, (StatusCode, String)> {
    let state = st.simulator_state();
    let a = verify_caller(&state.workload_registry, &state.shell_config, &headers).await?;
    let env_id = resolve_env(&headers, &a)?;
    let _ = q;
    let mut tx = begin_tenant_tx(&state.pool, env_id).await?;
    let rows: Vec<(Uuid, String, String, bool, Option<String>)> = sqlx::query_as(&format!(
        "SELECT id, simulator, family, enabled, active_scenario FROM {}.simulators \
         WHERE env_id = $1 ORDER BY family, simulator",
        state.config.schema
    ))
    .bind(env_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(db_err)?;
    let _ = tx.commit().await;

    Ok(Json(
        rows.into_iter()
            .map(|(id, simulator, family, enabled, active_scenario)| SimulatorRecord {
                id,
                env_id,
                family: SimulatorFamily::parse(&family).unwrap_or(state.config.family),
                simulator,
                enabled,
                active_scenario,
            })
            .collect(),
    ))
}

/// `POST /v1/scenarios/{id}/activate` - activate a scenario for this
/// environment, then refresh the cache and emit the event.
///
/// # Errors
///
/// 401/403 authorization, 404 unknown scenario, 502 database failure.
pub async fn activate_scenario<S: HasSimulatorState>(
    State(st): State<S>,
    headers: HeaderMap,
    Path(scenario_id): Path<Uuid>,
    Json(req): Json<ActivateScenarioRequest>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let state = st.simulator_state();
    let a = verify_caller(&state.workload_registry, &state.shell_config, &headers).await?;
    let env_id = resolve_env(&headers, &a)?;
    let action = format!("{}:simulator:write", state.config.service_type);
    sentin8::shield::runtime::require_policy(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new(&action),
    )
    .await?;

    // The scenario must be deterministic before it can be activated.
    let script: Option<Value> = {
        let mut tx = begin_tenant_tx(&state.pool, env_id).await?;
        let row: Option<Value> = sqlx::query_scalar(&format!(
            "SELECT script FROM {}.scenarios WHERE id = $1 AND env_id = $2",
            state.config.schema
        ))
        .bind(scenario_id)
        .bind(env_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;
        let _ = tx.commit().await;
        row
    };
    let script = script.ok_or((
        StatusCode::NOT_FOUND,
        format!("scenario {scenario_id} not found in this environment"),
    ))?;
    if let Err(path) = simul8_contracts::validate_deterministic(&script) {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("scenario is not deterministic: {path}"),
        ));
    }

    let mut tx = begin_tenant_tx(&state.pool, env_id).await?;
    let updated = sqlx::query(&format!(
        "UPDATE {0}.scenarios SET active = (id = $1), activated_at = CASE WHEN id = $1 \
         THEN now() ELSE activated_at END WHERE env_id = $2 AND simulator = $3",
        state.config.schema
    ))
    .bind(scenario_id)
    .bind(env_id)
    .bind(&req.simulator)
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    let _ = updated;

    sqlx::query(&format!(
        "UPDATE {}.simulators SET active_scenario = $1, updated_at = now() \
         WHERE env_id = $2 AND simulator = $3",
        state.config.schema
    ))
    .bind(&req.scenario)
    .bind(env_id)
    .bind(&req.simulator)
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;

    sentin8::bus::outbox::insert_outbox_row(
        &mut *tx,
        env_id,
        STREAM_FAMILY,
        "simul8:control:scenario:activated",
        &serde_json::json!({
            "family": req.family,
            "simulator": req.simulator,
            "scenario": req.scenario,
        }),
    )
    .await
    .map_err(outbox_err)?;
    tx.commit().await.map_err(db_err)?;

    refresh_scenario_cache(&state, env_id, &req.simulator).await?;
    Ok(Json(serde_json::json!({
        "simulator": req.simulator,
        "scenario": req.scenario,
        "activated": true,
    })))
}

/// `POST /v1/simulators/{simulator}/enable` and `disable`.
///
/// # Errors
///
/// 401/403 authorization, 502 database failure.
pub async fn set_simulator_enabled<S: HasSimulatorState>(
    State(st): State<S>,
    headers: HeaderMap,
    Path(simulator): Path<String>,
    enabled: bool,
) -> Result<Json<Value>, (StatusCode, String)> {
    let state = st.simulator_state();
    let a = verify_caller(&state.workload_registry, &state.shell_config, &headers).await?;
    let env_id = resolve_env(&headers, &a)?;
    let action = format!("{}:simulator:write", state.config.service_type);
    sentin8::shield::runtime::require_policy(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new(&action),
    )
    .await?;

    let mut tx = begin_tenant_tx(&state.pool, env_id).await?;
    let res = sqlx::query(&format!(
        "UPDATE {}.simulators SET enabled = $1, updated_at = now() \
         WHERE env_id = $2 AND simulator = $3",
        state.config.schema
    ))
    .bind(enabled)
    .bind(env_id)
    .bind(&simulator)
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    tx.commit().await.map_err(db_err)?;
    if res.rows_affected() == 0 {
        return Err((
            StatusCode::NOT_FOUND,
            format!("simulator '{simulator}' not found in this environment"),
        ));
    }
    Ok(Json(serde_json::json!({ "simulator": simulator, "enabled": enabled })))
}

/// `GET /v1/runs` - the message log, newest first.
///
/// # Errors
///
/// 401/403 authorization, 502 database failure.
pub async fn list_runs<S: HasSimulatorState>(
    State(st): State<S>,
    headers: HeaderMap,
) -> Result<Json<Vec<RunRecord>>, (StatusCode, String)> {
    let state = st.simulator_state();
    let a = verify_caller(&state.workload_registry, &state.shell_config, &headers).await?;
    let env_id = resolve_env(&headers, &a)?;
    let mut tx = begin_tenant_tx(&state.pool, env_id).await?;
    let rows: Vec<(
        Uuid,
        Uuid,
        String,
        Option<String>,
        Value,
        Value,
        String,
        chrono::DateTime<chrono::Utc>,
    )> = sqlx::query_as(&format!(
        "SELECT id, env_id, simulator, scenario, request, response, outcome, created_at \
         FROM (SELECT id, env_id, simulator, scenario, request, response, outcome, created_at \
                     FROM {}.runs WHERE env_id = $1 \
                    ORDER BY created_at DESC LIMIT 200) r",
        state.config.schema
    ))
    .bind(env_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(db_err)?;
    let _ = tx.commit().await;

    Ok(Json(
        rows.into_iter()
            .map(
                |(id, env_id, simulator, scenario, request, response, outcome, created_at)| {
                    RunRecord {
                        id,
                        env_id,
                        simulator,
                        scenario,
                        request,
                        response,
                        outcome,
                        created_at,
                    }
                },
            )
            .collect(),
    ))
}

// ── Admin UI surface ───────────────────────────────────────────────────────

/// `GET /v1/admin/ui/{page}` - the family's SDUI page definitions.
///
/// # Errors
///
/// 401/403 authorization, 404 unknown page.
pub async fn admin_ui_page<S: HasSimulatorState>(
    State(st): State<S>,
    headers: HeaderMap,
    Path(page): Path<String>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let state = st.simulator_state();
    let a = verify_caller(&state.workload_registry, &state.shell_config, &headers).await?;
    let _env_id = resolve_env(&headers, &a)?;

    let def = match page.as_str() {
        "overview" => simul8_admin_ui::AdminUiPage::new(format!(
            "{} Overview",
            state.config.service_type
        ))
        .card(
            "Simulator family",
            "Each simulator answers the real outside party's wire protocol and is driven by \
             a deterministic scenario. Enable a simulator for an environment, pick a scenario, \
             and every simulated interaction is recorded in the message log.",
        )
        .policy_link(),
        "simulators" => {
            let resource = simul8_admin_ui::Resource::new(
                "simulators",
                "Simulators",
                "/v1/admin/simulators",
            )
            .column("simulator", "Simulator", 200.0)
            .column("family", "Family", 120.0)
            .column("enabled", "Enabled", 90.0)
            .column("active_scenario", "Scenario", 180.0)
            .empty(
                "No simulators",
                "No simulator is registered for this family in this environment.",
            );
            simul8_admin_ui::AdminUiPage::new(format!(
                "{} Simulators",
                state.config.service_type
            ))
            .resource(&resource)
            .policy_link()
        }
        "runs" => {
            let resource = simul8_admin_ui::Resource::new("runs", "Message Log", "/v1/admin/runs")
                .column("simulator", "Simulator", 180.0)
                .column("outcome", "Outcome", 140.0)
                .column_format("created_at", "When", "datetime", 180.0)
                .empty(
                    "No interactions",
                    "No simulated interaction has been recorded in this environment yet.",
                );
            simul8_admin_ui::AdminUiPage::new(format!("{} Message Log", state.config.service_type))
                .resource(&resource)
                .policy_link()
        }
        other => {
            return Err((
                StatusCode::NOT_FOUND,
                format!("no admin page named '{other}'"),
            ))
        }
    };

    Ok(Json(simul8_admin_ui::page_response(def)))
}

/// `GET /v1/admin/{resource}` - the rows the admin tables read.
///
/// # Errors
///
/// 401/403 authorization, 404 unknown resource, 502 database failure.
pub async fn admin_rows<S: HasSimulatorState>(
    State(st): State<S>,
    headers: HeaderMap,
    Path(resource): Path<String>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let state = st.simulator_state();
    let a = verify_caller(&state.workload_registry, &state.shell_config, &headers).await?;
    let env_id = resolve_env(&headers, &a)?;
    let resource = resource.replace('_', "-");
    let mut tx = begin_tenant_tx(&state.pool, env_id).await?;

    let rows: Vec<Value> = match resource.as_str() {
        "simulators" => {
            sqlx::query_scalar(&format!(
                "SELECT to_jsonb(t) FROM (SELECT id, simulator, family, enabled, active_scenario \
                 FROM {}.simulators WHERE env_id = $1 ORDER BY family, simulator) t",
                state.config.schema
            ))
            .bind(env_id)
            .fetch_all(&mut *tx)
            .await
            .map_err(db_err)?
        }
        "runs" => {
            sqlx::query_scalar(&format!(
                "SELECT to_jsonb(t) FROM (SELECT id, simulator, scenario, outcome, \
                 to_char(created_at, 'YYYY-MM-DD\"T\"HH24:MI:SS') AS created_at \
                 FROM {}.runs WHERE env_id = $1 ORDER BY created_at DESC LIMIT 200) t",
                state.config.schema
            ))
            .bind(env_id)
            .fetch_all(&mut *tx)
            .await
            .map_err(db_err)?
        }
        other => {
            return Err((
                StatusCode::NOT_FOUND,
                format!("no admin resource named '{other}'"),
            ))
        }
    };
    let _ = tx.commit().await;

    Ok(Json(simul8_admin_ui::rows_response(rows)))
}

/// `POST /v1/reset` - reset this family's environment to its seeded state.
///
/// # Errors
///
/// 401/403 authorization, 502 database failure.
pub async fn reset_env<S: HasSimulatorState>(
    State(st): State<S>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, String)> {
    let state = st.simulator_state();
    let a = verify_caller(&state.workload_registry, &state.shell_config, &headers).await?;
    let env_id = resolve_env(&headers, &a)?;
    let action = format!("{}:simulator:write", state.config.service_type);
    sentin8::shield::runtime::require_policy(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new(&action),
    )
    .await?;

    let mut tx = begin_tenant_tx(&state.pool, env_id).await?;
    sqlx::query(&format!(
        "DELETE FROM {}.runs WHERE env_id = $1",
        state.config.schema
    ))
    .bind(env_id)
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    sqlx::query(&format!(
        "UPDATE {}.scenarios SET active = false, activated_at = NULL WHERE env_id = $1",
        state.config.schema
    ))
    .bind(env_id)
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    sqlx::query(&format!(
        "UPDATE {}.simulators SET active_scenario = NULL, updated_at = now() WHERE env_id = $1",
        state.config.schema
    ))
    .bind(env_id)
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;

    sentin8::bus::outbox::insert_outbox_row(
        &mut *tx,
        env_id,
        STREAM_FAMILY,
        "simul8:control:environment:reset",
        &serde_json::json!({ "service": state.config.service_type }),
    )
    .await
    .map_err(outbox_err)?;
    tx.commit().await.map_err(db_err)?;

    Ok(Json(serde_json::json!({
        "reset": true,
        "service": state.config.service_type,
        "env_id": env_id,
    })))
}

/// The generic management routes every family service mounts.
/// `GET /v1/provider-config` - describe the provider-config rows this family
/// declares the environment must configure (design §4.5(c)).
///
/// The operator form renders from this declaration; no console hardcodes a
/// family's configuration shape.
pub async fn provider_config<S: HasSimulatorState>(
    State(state): State<S>,
) -> Json<serde_json::Value> {
    let cfg = &state.simulator_state().config;
    Json(serde_json::json!({
        "service_type": cfg.service_type,
        "family": cfg.family,
        "simulators": cfg.simulators,
        "declarations": cfg.provider_declarations,
    }))
}

/// `POST /v1/provider-config` - adopt the simulator for this environment
/// (design §4.5(a)).
///
/// The environment configures the simulator exactly as it configures the real
/// provider: the same provider configuration shape plus the enable switch.
/// Nothing defaults to a simulator - an environment with no record uses the
/// real party or fails exactly as today.
///
/// # Errors
///
/// Propagates authorization or database failures.
pub async fn configure_provider<S: HasSimulatorState>(
    State(state): State<S>,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let st = state.simulator_state();
    let claims = verify_caller(&st.workload_registry, &st.shell_config, &headers).await?;
    let env_id = resolve_env(&headers, &claims)?;
    let provider_kind = body
        .get("provider_kind")
        .and_then(|v| v.as_str())
        .ok_or((StatusCode::UNPROCESSABLE_ENTITY, "provider_kind is required".to_string()))?;
    let provider_config = body
        .get("provider_config")
        .cloned()
        .unwrap_or_else(|| serde_json::json!({}));
    let enabled = body.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true);

    let mut tx = begin_tenant_tx(&st.pool, env_id).await?;
    let family = st.config.family.service_type().to_string();
    // Adopting the simulator enables every simulator id this family owns: the
    // gate checks the enabled row, and the operator configured the family, not
    // one id out of many. (An operator who wants one id off calls
    // `POST /v1/simulators/{id}/disable`.)
    let mut rows: Vec<(uuid::Uuid, String)> = Vec::new();
    for simulator in st.config.simulators {
        let row: (uuid::Uuid, String) = sqlx::query_as(&format!(
            "INSERT INTO {}.simulators (env_id, family, simulator, enabled) \
             VALUES ($1, $2, $3, $4) \
             ON CONFLICT (env_id, simulator) DO UPDATE SET enabled = EXCLUDED.enabled, \
                 updated_at = now() \
             RETURNING id, simulator",
            st.config.schema
        ))
        .bind(env_id)
        .bind(&family)
        .bind(*simulator)
        .bind(enabled)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;
        rows.push(row);
    }
    let _ = tx.commit().await;

    // The display/introspection cache is a read-side copy of the opt-in; refresh
    // it from the control plane off the request path (a refresh failure is
    // logged, never a refusal - the enabled rows above are the authority).
    if let Err((status, msg)) = refresh_opt_in(st, env_id).await {
        tracing::debug!(%status, %msg, "simul8: opt-in cache refresh after configure");
    }

    let configured: Vec<serde_json::Value> = rows
        .iter()
        .map(|(id, simulator)| {
            serde_json::json!({ "id": id, "simulator": simulator, "enabled": enabled })
        })
        .collect();
    Ok(Json(serde_json::json!({
        "configured": true,
        "env_id": env_id,
        "family": family,
        "provider_kind": provider_kind,
        "provider_config": provider_config,
        "enabled": enabled,
        "simulators": configured,
    })))
}

/// Register the shared management routes (simulators, scenarios, runs,
/// admin UI, provider config) onto a family service's router.
pub fn management_routes<S>(router: axum::Router<S>) -> axum::Router<S>
where
    S: HasSimulatorState + Clone + Send + Sync + 'static,
{
    use axum::routing::{get, post};
    // `/v1/health` is NOT registered here: every family service (and the
    // control plane) mounts its own `crate::handlers::health`, which reports
    // its own service identity. Registering it here as well made the router
    // panic at boot with "Overlapping method route. Handler for `GET
    // /v1/health` already exists".
    router
        .route("/v1/simulators", get(list_simulators::<S>))
        .route(
            "/v1/simulators/{simulator}/enable",
            post(enable_simulator::<S>),
        )
        .route(
            "/v1/simulators/{simulator}/disable",
            post(disable_simulator::<S>),
        )
        .route(
            "/v1/scenarios/{id}/activate",
            post(activate_scenario::<S>),
        )
        .route("/v1/runs", get(list_runs::<S>))
        .route("/v1/reset", post(reset_env::<S>))
        .route("/v1/admin/ui/{page}", get(admin_ui_page::<S>))
        .route("/v1/admin/{resource}", get(admin_rows::<S>))
        .route(
            "/v1/provider-config",
            get(provider_config::<S>).post(configure_provider::<S>),
        )
}

/// `POST /v1/simulators/{simulator}/enable`.
///
/// # Errors
///
/// Propagates authorization or database failures.
pub async fn enable_simulator<S: HasSimulatorState>(
    state: State<S>,
    headers: HeaderMap,
    simulator: Path<String>,
) -> Result<Json<Value>, (StatusCode, String)> {
    set_simulator_enabled(state, headers, simulator, true).await
}

/// `POST /v1/simulators/{simulator}/disable`.
///
/// # Errors
///
/// Propagates authorization or database failures.
pub async fn disable_simulator<S: HasSimulatorState>(
    state: State<S>,
    headers: HeaderMap,
    simulator: Path<String>,
) -> Result<Json<Value>, (StatusCode, String)> {
    set_simulator_enabled(state, headers, simulator, false).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simulator_config_keeps_family_identity() {
        let cfg = SimulatorConfig::new(
            "simul8:cards",
            SimulatorFamily::Cards,
            &["iso8583"],
            "cards",
        );
        assert_eq!(cfg.family.service_type(), cfg.service_type);
        assert_eq!(cfg.schema, "cards");
    }

    #[test]
    fn only_this_familys_provider_configured_is_ours() {
        assert!(provider_event_is_ours(
            "simul8:control:provider:configured",
            Some("cards"),
            "cards"
        ));
        assert!(!provider_event_is_ours(
            "simul8:control:provider:configured",
            Some("push"),
            "cards"
        ));
        assert!(!provider_event_is_ours(
            "simul8:control:scenario:activated",
            Some("cards"),
            "cards"
        ));
        assert!(!provider_event_is_ours(
            "simul8:control:provider:configured",
            None,
            "cards"
        ));
    }

    #[test]
    fn an_operator_switch_overwrites_and_a_boot_seed_does_not() {
        assert!(opt_in_conflict_clause(true).contains("DO UPDATE"));
        assert_eq!(opt_in_conflict_clause(false), "DO NOTHING");
    }
}
