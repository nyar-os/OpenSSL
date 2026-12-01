//! Platform-neutral N-API surface for OpenSSL.
//!
//! This crate forwards generic capabilities to the `wae` facade and contains no
//! platform `cfg` branches and no platform string literals. Missing host
//! capabilities arrive as structured upstream errors. Audit is wrapped at every
//! capability boundary through the shared `wae.audit/v0` facility.
//!
//! The skeleton round registers the full capability table. `acme-plan` is the
//! local-only planning capability, while `acme-issue` drives the real issuance
//! state machine over the product-owned HTTPS transport. Every other domain
//! command resolves to `not_implemented` with a stable code.

#![deny(missing_docs)]
// `wae::Error` carries structured host context; boxing every N-API result
// would only move the allocation to the boundary.
#![allow(clippy::result_large_err)]

use std::{cell::RefCell, env, path::PathBuf, time::Duration};

use boost_net::http::Url;
use open_ssl_core::{
    CapabilityState, Error as CoreError, ErrorKind,
    audit::capability_ids,
    config::{IssueConfig, ResolvedTarget},
    csrs::{self, CsrOptions},
    delivery::Delivery,
    dns::{
        MANUAL_PROVIDER,
        cloudflare::{Cloudflare, DEFAULT_API_BASE, PROVIDER_ID as CLOUDFLARE_PROVIDER, Zone},
        credentials::{self, ApiKeySummary, ProjectRoot, delete_global_api_key_with, global_api_keys_with, set_global_api_key_with},
    },
    flow::{self, FlowOptions, FlowOutcome},
    platform::{CapabilityItem, capabilities as core_capabilities, platform as core_platform},
    state::{DirectoryKind, IssuePlan, plan_issue, plan_issue_scoped},
    store::{Store, default_db_path},
    tls::HttpsTransport,
};
use serde::Serialize;
use serde_json::{Value, json};
use wae::{
    CallContext, Error, JsValue, Result, function, optional_string_prop, register_module,
    webview::{IpcHandler, IpcOutcome, IpcSink, OpenOptions, WebViewError, open},
};

mod audit;

use audit::Summary;
use wae::audit::Mode;

const APP_TITLE: &str = "OpenSSL";
const GUI_DIR_ENV: &str = "OPEN_SSL_GUI";

thread_local! {
    static GUI: RefCell<Option<wae::webview::WebViewHost>> = const { RefCell::new(None) };
}

/// GUI host IPC bound to one project root.
struct HostIpc {
    project: ProjectRoot,
    /// Test hook: use this directory for the user-level YYDB file instead of
    /// `~/.open-ssl`. `None` means the real user store.
    data_dir: Option<PathBuf>,
    /// GUI is launched globally and ignores the project `.secrets` override;
    /// it resolves provider tokens from the user-level YYDB only.
    include_project_secrets: bool,
}

impl IpcHandler for HostIpc {
    fn on_ipc(&mut self, message: &str, _sink: &IpcSink) -> IpcOutcome {
        let Ok(request) = serde_json::from_str::<Value>(message)
        else {
            return IpcOutcome::ReplyToPage(r#"{"ok":false,"error":"invalid json"}"#.to_string());
        };
        let rid = request.get("rid").and_then(Value::as_str).map(str::to_owned);
        stamp_rid(dispatch(&self.project, self.data_dir.as_deref(), self.include_project_secrets, &request), rid.as_deref())
    }
}

/// Echo the caller's request id so concurrent page requests correlate to their own reply.
fn stamp_rid(outcome: IpcOutcome, rid: Option<&str>) -> IpcOutcome {
    let Some(rid) = rid
    else {
        return outcome;
    };
    match outcome {
        IpcOutcome::ReplyToPage(text) => {
            if let Ok(mut value) = serde_json::from_str::<Value>(&text)
                && let Some(object) = value.as_object_mut()
            {
                object.insert("rid".to_owned(), Value::String(rid.to_owned()));
                return IpcOutcome::ReplyToPage(reply(value));
            }
            IpcOutcome::ReplyToPage(text)
        }
        other => other,
    }
}

fn ok_reply(kind: &str, value: Value) -> IpcOutcome {
    IpcOutcome::ReplyToPage(reply(json!({ "ok": true, "type": kind, "data": value })))
}

fn err_reply(kind: &str, error: &CoreError) -> IpcOutcome {
    IpcOutcome::ReplyToPage(reply(json!({ "ok": false, "type": kind, "error": error_payload(error) })))
}

/// Run one IPC operation under the audit boundary and shape the page reply.
fn audited(
    kind: &str,
    capability: &str,
    mode: Mode,
    params: Value,
    body: impl FnOnce() -> open_ssl_core::Result<(Value, Summary)>,
) -> IpcOutcome {
    match audit::run(capability, mode, params, body) {
        Ok(value) => ok_reply(kind, value),
        Err(error) => err_reply(kind, &error),
    }
}

fn to_json<T: Serialize>(value: &T) -> open_ssl_core::Result<Value> {
    serde_json::to_value(value).map_err(|error| CoreError::new(ErrorKind::Internal { detail: format!("serialize failed: {error}") }))
}

/// Dispatch one parsed page request.
fn dispatch(project: &ProjectRoot, data_dir: Option<&std::path::Path>, include_project_secrets: bool, request: &Value) -> IpcOutcome {
    let store = || match data_dir {
        Some(directory) => Store::open(directory.join("open-ssl.yydb")),
        None => Store::open_default(),
    };
    let kind = request.get("type").and_then(Value::as_str).unwrap_or_default();
    match kind {
        "close" => IpcOutcome::CloseWindow,
        "capabilities" => audited(kind, capability_ids::CAPABILITIES, Mode::DryRun, Value::Null, || {
            let report = capability_report();
            Ok((to_json(&report)?, Summary::new(report.items.len() as u64, "capabilities")))
        }),
        "project" => audited(kind, capability_ids::PROJECT_INFO, Mode::DryRun, Value::Null, || {
            let store = store().ok();
            let info = project_info(project, store.as_ref())?;
            Ok((to_json(&info)?, Summary::new(1, "project summary")))
        }),
        "certificate.list" => audited(kind, capability_ids::CERTIFICATE_LIST, Mode::DryRun, Value::Null, || {
            let delivery = Delivery::new(project);
            let items = delivery.summaries()?;
            let current = delivery.current()?.map(|generation| generation.id);
            Ok((json!({ "items": items, "current": current }), Summary::new(items.len() as u64, "certificate generations")))
        }),
        "csr.list" => match store() {
            Ok(store) => audited(kind, capability_ids::CSR_LIST, Mode::DryRun, Value::Null, || {
                let items = csrs::list(&store)?;
                Ok((to_json(&items)?, Summary::new(items.len() as u64, "certificate signing requests")))
            }),
            Err(error) => err_reply(kind, &error),
        },
        "csr.create" => match csr_options_from_json(request) {
            Ok(options) => match store() {
                Ok(store) => {
                    let params = json!({
                        "commonName": &options.common_name,
                        "sans": options.dns_names.len() + options.ip_addresses.len() + options.emails.len() + options.uris.len(),
                        "keyAlgorithm": options.key_algorithm.clone().unwrap_or_else(|| "p256".to_owned()),
                    });
                    audited(kind, capability_ids::CSR_CREATE, Mode::Execute, params, || {
                        let detail = csrs::create(&store, &options)?;
                        Ok((to_json(&detail)?, Summary::new(1, format!("CSR {}", detail.record.id))))
                    })
                }
                Err(error) => err_reply(kind, &error),
            },
            Err(error) => err_reply(kind, &error),
        },
        "csr.inspect" => match (request_string(request, "id"), store()) {
            (Ok(id), Ok(store)) => audited(kind, capability_ids::CSR_INSPECT, Mode::DryRun, json!({ "id": &id }), || {
                let detail = csrs::inspect(&store, &id)?;
                Ok((to_json(&detail)?, Summary::new(1, format!("CSR {id}"))))
            }),
            (Err(error), _) | (_, Err(error)) => err_reply(kind, &error),
        },
        "csr.delete" => match (request_string(request, "id"), store()) {
            (Ok(id), Ok(store)) => audited(kind, capability_ids::CSR_DELETE, Mode::Execute, json!({ "id": &id }), || {
                let record = csrs::delete(&store, &id)?;
                Ok((json!({ "ok": true, "deleted": record.id }), Summary::new(1, format!("delete CSR {id}"))))
            }),
            (Err(error), _) | (_, Err(error)) => err_reply(kind, &error),
        },
        "apiKey.list" => match store() {
            Ok(store) => audited(kind, capability_ids::API_KEY_LIST, Mode::DryRun, Value::Null, || {
                let items = global_api_keys_with(&store)?;
                Ok((to_json(&items)?, Summary::new(items.len() as u64, "provider API keys")))
            }),
            Err(error) => err_reply(kind, &error),
        },
        "apiKey.set" => match (request_string(request, "provider"), request_string(request, "token"), store()) {
            (Ok(provider), Ok(token), Ok(store)) => {
                let params = json!({ "provider": &provider });
                audited(kind, capability_ids::API_KEY_SET, Mode::Execute, params, || {
                    let summary = set_global_api_key_with(&store, &provider, &token)?;
                    Ok((to_json(&summary)?, Summary::new(1, format!("set API key for {provider}"))))
                })
            }
            (Err(error), _, _) | (_, Err(error), _) | (_, _, Err(error)) => err_reply(kind, &error),
        },
        "apiKey.delete" => match (request_string(request, "provider"), store()) {
            (Ok(provider), Ok(store)) => {
                let params = json!({ "provider": &provider });
                audited(kind, capability_ids::API_KEY_DELETE, Mode::Execute, params, || {
                    delete_global_api_key_with(&store, &provider)?;
                    Ok((json!({ "ok": true, "provider": provider }), Summary::new(1, format!("delete API key for {provider}"))))
                })
            }
            (Err(error), _) | (_, Err(error)) => err_reply(kind, &error),
        },
        "audit.query" => {
            let filter = query_from_json(request);
            let params = json!({ "capability": &filter.capability, "limit": filter.limit });
            audited(kind, capability_ids::AUDIT_QUERY, Mode::DryRun, params, || {
                let entries = audit::query(&filter).map_err(|error| CoreError::new(ErrorKind::Internal { detail: error.to_string() }))?;
                Ok((json!({ "items": entries }), Summary::new(entries.len() as u64, "audit query")))
            })
        }
        "acme.plan" => match issue_arguments_from_json(project, request) {
            Ok(arguments) => match resolve_target(&arguments) {
                Ok((resolved, target)) => {
                    let params = issue_params(&target, &arguments.identifiers, None);
                    audited(kind, capability_ids::ACME_PLAN, Mode::DryRun, params, || {
                        let plan =
                            plan_issue_scoped(&resolved, target.kind, &target.dns_provider, &arguments.identifiers, include_project_secrets)?;
                        Ok((to_json(&plan)?, Summary::new(arguments.identifiers.len() as u64, plan_summary(&target, &arguments.identifiers))))
                    })
                }
                Err(error) => err_reply(kind, &error),
            },
            Err(error) => err_reply(kind, &error),
        },
        "acme.issue" => match issue_arguments_from_json(project, request) {
            Ok(arguments) => match resolve_target(&arguments) {
                Ok((resolved, target)) => {
                    let dry_run = request.get("dryRun").and_then(Value::as_bool).unwrap_or(false);
                    let mode = if dry_run { Mode::DryRun } else { Mode::Execute };
                    let params = issue_params(&target, &arguments.identifiers, Some(dry_run));
                    let outcome = audited(kind, capability_ids::ACME_ISSUE, mode, params, || {
                        let outcome = issue_with(&resolved, &arguments, &target, dry_run, include_project_secrets)?;
                        let summary =
                            Summary::new(arguments.identifiers.len() as u64, issue_summary(&target, &arguments.identifiers, &outcome));
                        Ok((to_json(&outcome)?, summary))
                    });
                    open_ssl_core::perf::maybe_report_stderr();
                    outcome
                }
                Err(error) => err_reply(kind, &error),
            },
            Err(error) => err_reply(kind, &error),
        },
        other => IpcOutcome::ReplyToPage(reply(json!({ "ok": false, "type": other, "error": format!("unknown message: {other}") }))),
    }
}

/// Project summary shown on the GUI overview page.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ProjectInfo {
    project_root: String,
    config_file: String,
    config_present: bool,
    kind: &'static str,
    dns_provider: String,
    zone_id: Option<String>,
    zone_name: Option<String>,
    contact: Vec<String>,
    secrets_file: String,
    secrets_present: bool,
    data_dir: String,
    db_path: String,
    db_present: bool,
    csr_count: usize,
    api_key_count: usize,
    certificate_count: usize,
    current_generation: Option<String>,
}

fn project_info(project: &ProjectRoot, store: Option<&Store>) -> open_ssl_core::Result<ProjectInfo> {
    let config = IssueConfig::load(project)?;
    let kind = config.as_ref().and_then(|entry| entry.kind).unwrap_or(DirectoryKind::Staging);
    let dns_provider = config.as_ref().and_then(|entry| entry.dns_provider.clone()).unwrap_or_else(|| MANUAL_PROVIDER.to_owned());
    let (zone_id, zone_name, contact) = match &config {
        Some(entry) => (
            entry.zone.as_ref().and_then(|zone| zone.id.clone()),
            entry.zone.as_ref().and_then(|zone| zone.name.clone()),
            entry.contact.clone(),
        ),
        None => (None, None, Vec::new()),
    };
    let delivery = Delivery::new(project);
    let db_path = store.map(|store| store.path().to_path_buf()).or_else(|| default_db_path().ok());
    Ok(ProjectInfo {
        project_root: project.as_path().display().to_string(),
        config_file: IssueConfig::file(project).display().to_string(),
        config_present: IssueConfig::file(project).is_file(),
        kind: kind.as_str(),
        dns_provider,
        zone_id,
        zone_name,
        contact,
        secrets_file: project.secrets_file().display().to_string(),
        secrets_present: project.secrets_file().is_file(),
        data_dir: db_path.as_ref().and_then(|path| path.parent()).map(|path| path.display().to_string()).unwrap_or_default(),
        db_path: db_path.as_ref().map(|path| path.display().to_string()).unwrap_or_default(),
        db_present: db_path.as_ref().is_some_and(|path| path.is_file()),
        csr_count: store.map(|store| csrs::list(store).map(|items| items.len())).transpose()?.unwrap_or(0),
        api_key_count: store.map(|store| global_api_keys_with(store).map(|items| items.len())).transpose()?.unwrap_or(0),
        certificate_count: delivery.generations()?.len(),
        current_generation: delivery.current()?.map(|generation| generation.id),
    })
}

fn csr_options_from_json(request: &Value) -> open_ssl_core::Result<CsrOptions> {
    serde_json::from_value(request.clone()).map_err(|error| invalid_argument(format!("CSR options are invalid: {error}")))
}

fn request_string(request: &Value, name: &str) -> open_ssl_core::Result<String> {
    request
        .get(name)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| invalid_argument(format!("`{name}` is required")))
}

fn request_string_array(request: &Value, name: &str) -> open_ssl_core::Result<Vec<String>> {
    match request.get(name) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| item.as_str().map(str::to_owned).ok_or_else(|| invalid_argument(format!("`{name}` must be an array of strings"))))
            .collect(),
        Some(_) => Err(invalid_argument(format!("`{name}` must be an array of strings"))),
    }
}

fn query_from_json(request: &Value) -> wae::audit::Query {
    wae::audit::Query {
        actor_kind: request.get("kind").and_then(Value::as_str).map(|value| actor_kind(Some(value))),
        actor_id: request.get("id").and_then(Value::as_str).map(str::to_owned),
        capability: request.get("capability").and_then(Value::as_str).map(str::to_owned),
        from_ms: request.get("fromMs").and_then(Value::as_i64).map(|value| value.max(0) as u64),
        to_ms: request.get("toMs").and_then(Value::as_i64).map(|value| value.max(0) as u64),
        limit: request.get("limit").and_then(Value::as_i64).map(|value| value.max(0) as usize),
    }
}

fn issue_arguments_from_json(project: &ProjectRoot, request: &Value) -> open_ssl_core::Result<IssueArguments> {
    let identifiers = request_string_array(request, "identifiers")?;
    if identifiers.is_empty() {
        return Err(invalid_argument("`identifiers` must not be empty"));
    }
    let kind = match request.get("kind").and_then(Value::as_str) {
        Some(value) => Some(directory_kind(value)?),
        None => None,
    };
    Ok(IssueArguments {
        project_root: Some(project.as_path().to_path_buf()),
        kind,
        dns_provider: request.get("dnsProvider").and_then(Value::as_str).map(str::to_owned),
        identifiers,
        dns_zone_id: request.get("dnsZoneId").and_then(Value::as_str).map(str::to_owned),
        dns_zone_name: request.get("dnsZoneName").and_then(Value::as_str).map(str::to_owned),
        contact: request_string_array(request, "contact")?,
        action: request.get("action").and_then(Value::as_str).map(str::to_owned),
    })
}

fn reply(value: Value) -> String {
    serde_json::to_string(&value).unwrap_or_else(|_| r#"{"ok":false,"error":"serialization failed"}"#.to_string())
}

/// The structured error shape used by page IPC replies and the CLI.
fn error_payload(error: &CoreError) -> Value {
    let platform = core_platform();
    json!({
        "code": error.code().as_str(),
        "capability": error.capability(),
        "platform": format!("{}-{}", platform.os, platform.arch),
        "message": error.message(),
    })
}

/// Project one core failure into the structured native error contract.
///
/// The JS boundary reads `error.code` and `error.detail`; the human message is
/// carried by the exception text and may change without breaking machine
/// branches. The message never contains a serialized payload.
fn core_error(error: CoreError) -> Error {
    let code = error.code().as_str();
    let platform = core_platform();
    let detail = json!({
        "capability": error.capability(),
        "platform": format!("{}-{}", platform.os, platform.arch),
    });
    let native = Error::new(error.message()).code(code).detail(detail);
    // Capability errors are refusals, so the audit record uses `rejected` with the
    // capability state code instead of a generic execution failure.
    if audit::is_refusal(error.code()) { native.refused(code) } else { native }
}

/// Upstream host failure codes that mean a required GUI dependency is missing.
const GUI_DEPENDENCY_CODES: &[&str] = &["webview2_runtime_missing", "webkit_dependency_missing", "webkit_symbol_missing", "gtk_init_failed"];

fn webview_error(error: WebViewError) -> CoreError {
    match &error {
        WebViewError::Unsupported { capability, .. } => CoreError::new(ErrorKind::UnsupportedPlatform {
            capability: Some(capability_ids::GUI.to_owned()),
            detail: format!("upstream webview capability {capability:?} is unavailable on this target"),
        }),
        WebViewError::Host(failure) if GUI_DEPENDENCY_CODES.contains(&failure.code) => CoreError::new(ErrorKind::DependencyBlocked {
            dependency: error.to_string(),
            capability: Some(capability_ids::GUI.to_owned()),
            detail: error.to_string(),
        }),
        _ => CoreError::new(ErrorKind::Internal { detail: error.to_string() }),
    }
}

/// Capability report with the upstream facade row the domain cannot know about.
///
/// The `wae` facade only compiles on targets that carry a WebView backend, so `gui`
/// exists wherever this crate builds. Missing runtime libraries still surface from
/// `gui-open` as `dependency_blocked`, because the Linux backend resolves GTK at
/// runtime rather than at build time.
fn capability_report() -> open_ssl_core::platform::CapabilitiesReport {
    let mut report = core_capabilities();
    report.items.push(CapabilityItem {
        id: capability_ids::GUI,
        state: None,
        code: None,
        reason: "available",
        detail: "Host the WebView GUI over the same native capability boundary.",
    });
    let note = "`gui` covers `openGui`, `pumpEvents`, `closeGui` and `isGuiOpen`, missing runtime dependencies surface as `dependency_blocked` from `gui-open`";
    report.notes.push(note);
    report
}

/// Resolve a domain capability to its structured refusal.
///
/// Available capabilities keep dedicated exports, unknown ids are caller errors,
/// and the remaining registered domain capabilities are still `not_implemented`.
fn invoke_error(capability: &str) -> CoreError {
    let report = core_capabilities();
    let Some(item) = report.get(capability)
    else {
        return CoreError::new(ErrorKind::InvalidArgument { detail: format!("unknown capability `{capability}`") });
    };
    if item.is_available() {
        return CoreError::new(ErrorKind::InvalidArgument {
            detail: format!("`{capability}` has a dedicated export, use it instead of `invoke`"),
        });
    }
    let capability = Some(item.id.to_owned());
    match item.state.unwrap_or(CapabilityState::NotImplemented) {
        CapabilityState::UnsupportedPlatform => CoreError::new(ErrorKind::UnsupportedPlatform { capability, detail: item.reason.to_owned() }),
        CapabilityState::NotImplemented => CoreError::new(ErrorKind::NotImplemented { capability, detail: item.reason.to_owned() }),
        CapabilityState::DependencyBlocked => {
            CoreError::new(ErrorKind::DependencyBlocked { dependency: item.id.to_owned(), capability, detail: item.reason.to_owned() })
        }
    }
}

fn json_to_js(env: wae::Env, value: Value) -> Result<JsValue> {
    match value {
        Value::Null => env.null(),
        Value::Bool(value) => env.boolean(value),
        Value::Number(number) => match number.as_i64() {
            Some(value) => env.int64(value),
            None => env.double(number.as_f64().unwrap_or(0.0)),
        },
        Value::String(text) => env.string(&text),
        Value::Array(items) => {
            let array = env.array_with_length(items.len())?;
            for (index, item) in items.into_iter().enumerate() {
                array.set_element(index as u32, json_to_js(env, item)?)?;
            }
            Ok(array)
        }
        Value::Object(map) => {
            let object = env.object()?;
            for (key, item) in map {
                object.set_named(&key, json_to_js(env, item)?)?;
            }
            Ok(object)
        }
    }
}

fn value_to_js<T: serde::Serialize>(ctx: &CallContext, value: &T) -> Result<JsValue> {
    let json = serde_json::to_value(value).map_err(|error| Error::new(format!("serialize failed: {error}")))?;
    json_to_js(ctx.env(), json)
}

fn object_arg(ctx: &CallContext) -> Result<Option<JsValue>> {
    let Some(arg) = ctx.args().first().copied()
    else {
        return Ok(None);
    };
    if arg.is_undefined()? {
        return Ok(None);
    }
    Ok(Some(arg))
}

fn resolve_gui_dir(requested: Option<String>) -> Result<String> {
    if let Some(dir) = requested
        && !dir.trim().is_empty()
    {
        return Ok(dir);
    }
    if let Ok(dir) = env::var(GUI_DIR_ENV)
        && !dir.trim().is_empty()
    {
        return Ok(dir);
    }
    let candidates = [PathBuf::from("projects/open-ssl.ts/packages/open-ssl/dist/gui"), PathBuf::from("dist/gui"), PathBuf::from("gui")];
    for candidate in candidates {
        if candidate.join("index.html").is_file() {
            return Ok(candidate.display().to_string());
        }
    }
    Err(Error::new("gui content dir not found: pass `contentDir` or build `projects/open-ssl.ts/packages/open-ssl/dist/gui`"))
}

fn actor_kind(value: Option<&str>) -> wae::audit::ActorKind {
    match value {
        Some(value) if value.eq_ignore_ascii_case("agent") => wae::audit::ActorKind::Agent,
        _ => wae::audit::ActorKind::User,
    }
}

fn query_from_arg(arg: Option<JsValue>) -> Result<wae::audit::Query> {
    let mut query = wae::audit::Query::default();
    let Some(arg) = arg
    else {
        return Ok(query);
    };
    query.actor_kind = optional_string_prop(arg, "kind")?.map(|value| actor_kind(Some(value.as_str())));
    query.actor_id = optional_string_prop(arg, "id")?;
    query.capability = optional_string_prop(arg, "capability")?;
    query.from_ms = optional_i64(arg, "fromMs")?.map(|value| value.max(0) as u64);
    query.to_ms = optional_i64(arg, "toMs")?.map(|value| value.max(0) as u64);
    query.limit = optional_i64(arg, "limit")?.map(|value| value.max(0) as usize);
    Ok(query)
}

fn optional_i64(obj: JsValue, name: &str) -> Result<Option<i64>> {
    let value = obj.get_named(name)?;
    if value.is_undefined()? {
        return Ok(None);
    }
    Ok(Some(value.as_i64()?))
}

#[function]
fn version(ctx: CallContext) -> Result<JsValue> {
    let result = audit::run(capability_ids::VERSION, Mode::DryRun, Value::Null, || {
        Ok((env!("CARGO_PKG_VERSION").to_string(), Summary::new(0, "version")))
    });
    match result {
        Ok(version) => ctx.env().string(&version),
        Err(error) => Err(core_error(error)),
    }
}

#[function]
fn capabilities(ctx: CallContext) -> Result<JsValue> {
    let result = audit::run(capability_ids::CAPABILITIES, Mode::DryRun, Value::Null, || {
        let report = capability_report();
        let summary = Summary::new(report.items.len() as u64, "capabilities");
        Ok((report, summary))
    });
    match result {
        Ok(report) => value_to_js(&ctx, &report),
        Err(error) => Err(core_error(error)),
    }
}

/// Resolve one domain capability. The skeleton round always refuses with the
/// capability's stable unavailable code.
#[function]
fn invoke(ctx: CallContext) -> Result<JsValue> {
    let capability = ctx.args().first().copied().ok_or_else(|| Error::new("invoke requires a capability id"))?.as_string()?;
    let refusal = invoke_error(&capability);
    let result = audit::run(&capability, Mode::Execute, json!({ "capability": &capability }), move || Err(refusal));
    match result {
        Ok(()) => Err(Error::new("invoke must not resolve in the skeleton round")),
        Err(error) => Err(core_error(error)),
    }
}

#[function(js_name = "openGui")]
fn open_gui(ctx: CallContext) -> Result<JsValue> {
    let arg = object_arg(&ctx)?;
    let content_dir = resolve_gui_dir(arg.and_then(|obj| optional_string_prop(obj, "contentDir").ok().flatten()))?;
    let title = arg.and_then(|obj| optional_string_prop(obj, "title").ok().flatten()).unwrap_or_else(|| APP_TITLE.to_string());
    let requested_project = arg.and_then(|obj| optional_string_prop(obj, "projectRoot").ok().flatten());
    let project = match requested_project.as_deref().map(str::trim) {
        Some(path) if !path.is_empty() => ProjectRoot::new(path),
        _ => ProjectRoot::from_current_dir(),
    }
    .map_err(core_error)?;
    let project_root = project.as_path().display().to_string();
    let params = json!({ "contentDir": &content_dir, "title": &title, "projectRoot": &project_root });

    let result = audit::run(capability_ids::GUI, Mode::Execute, params, || {
        let options = OpenOptions::from_content_dir(&content_dir, &title);
        let host = open(options, Box::new(HostIpc { project, data_dir: None, include_project_secrets: false })).map_err(webview_error)?;
        let backend = host.backend_name().to_string();
        GUI.with(|slot| {
            *slot.borrow_mut() = Some(host);
        });
        Ok((backend, Summary::new(1, "gui window opened")))
    });
    match result {
        Ok(backend) => {
            let object = ctx.env().object()?;
            object.set_named("backend", ctx.env().string(&backend)?)?;
            object.set_named("projectRoot", ctx.env().string(&project_root)?)?;
            Ok(object)
        }
        Err(error) => Err(core_error(error)),
    }
}

#[function(js_name = "pumpEvents")]
fn pump_events(ctx: CallContext) -> Result<JsValue> {
    let result = audit::run(capability_ids::GUI, Mode::Execute, Value::Null, || {
        let alive = GUI.with(|slot| slot.borrow_mut().as_mut().map(|host| host.pump()).unwrap_or(false));
        Ok((alive, Summary::new(1, "gui event pump")))
    });
    match result {
        Ok(alive) => ctx.env().boolean(alive),
        Err(error) => Err(core_error(error)),
    }
}

#[function(js_name = "closeGui")]
fn close_gui(ctx: CallContext) -> Result<JsValue> {
    let result = audit::run(capability_ids::GUI, Mode::Execute, Value::Null, || {
        let closed = GUI.with(|slot| {
            let mut slot = slot.borrow_mut();
            match slot.as_mut() {
                Some(host) => host.close().is_ok(),
                None => false,
            }
        });
        if closed {
            GUI.with(|slot| {
                slot.borrow_mut().take();
            });
        }
        Ok((closed, Summary::new(1, "gui window close")))
    });
    match result {
        Ok(closed) => ctx.env().boolean(closed),
        Err(error) => Err(core_error(error)),
    }
}

#[function(js_name = "isGuiOpen")]
fn is_gui_open(ctx: CallContext) -> Result<JsValue> {
    let result = audit::run(capability_ids::GUI, Mode::DryRun, Value::Null, || {
        let alive = GUI.with(|slot| slot.borrow().as_ref().map(|host| host.is_alive()).unwrap_or(false));
        Ok((alive, Summary::new(1, "gui status")))
    });
    match result {
        Ok(alive) => ctx.env().boolean(alive),
        Err(error) => Err(core_error(error)),
    }
}

/// Serve the loopback harness channel over the GUI window that is already open.
///
/// `wae-harness run` starts the app with `WAE_HARNESS_PORT` / `WAE_HARNESS_TOKEN`;
/// this entry drives the real window instead of opening a second copy. Without
/// the environment variable it returns `false` immediately, so the ordinary
/// `pumpEvents` loop keeps owning the window.
#[function(js_name = "serveHarness")]
fn serve_harness(ctx: CallContext) -> Result<JsValue> {
    let result = audit::run(capability_ids::GUI, Mode::Execute, Value::Null, || {
        let host = GUI.with(|slot| slot.borrow_mut().take());
        let Some(host) = host
        else {
            return Err(CoreError::new(ErrorKind::Internal { detail: "gui is not open".to_owned() }));
        };
        let mut harness = wae::harness::PlatformHarness::from_host(host);
        let served = wae::harness::serve_from_env(&mut harness);
        GUI.with(|slot| {
            *slot.borrow_mut() = Some(harness.into_host());
        });
        match served {
            Ok(served) => Ok((served, Summary::new(1, "gui harness served"))),
            Err(error) => Err(CoreError::new(ErrorKind::Internal { detail: format!("harness channel failed: {error}") })),
        }
    });
    match result {
        Ok(served) => ctx.env().boolean(served),
        Err(error) => Err(core_error(error)),
    }
}

#[function(js_name = "configureAudit")]
fn configure_audit(ctx: CallContext) -> Result<JsValue> {
    let arg = object_arg(&ctx)?;
    let actor = wae::audit::Actor {
        kind: actor_kind(arg.and_then(|obj| optional_string_prop(obj, "actorKind").ok().flatten()).as_deref()),
        id: arg.and_then(|obj| optional_string_prop(obj, "actorId").ok().flatten()).unwrap_or_else(|| "unknown".to_string()),
        source: arg.and_then(|obj| optional_string_prop(obj, "actorSource").ok().flatten()).unwrap_or_else(|| "local".to_string()),
    };
    let session = arg.and_then(|obj| optional_string_prop(obj, "session").ok().flatten());
    let host = arg.and_then(|obj| optional_string_prop(obj, "host").ok().flatten());
    audit::configure(actor, session, host);
    let object = ctx.env().object()?;
    object.set_named("ok", ctx.env().boolean(true)?)?;
    Ok(object)
}

#[function(js_name = "auditQuery")]
fn audit_query(ctx: CallContext) -> Result<JsValue> {
    let filter = query_from_arg(ctx.args().first().copied())?;
    let params = json!({ "capability": filter.capability, "limit": filter.limit });
    let result = audit::run(capability_ids::AUDIT_QUERY, Mode::DryRun, params, || {
        let entries = audit::query(&filter).map_err(|error| CoreError::new(ErrorKind::Internal { detail: error.to_string() }))?;
        let summary = Summary::new(entries.len() as u64, "audit query");
        Ok((entries, summary))
    });
    match result {
        Ok(entries) => {
            let json = serde_json::to_string(&entries).map_err(|error| Error::new(error.to_string()))?;
            ctx.env().string(&json)
        }
        Err(error) => Err(core_error(error)),
    }
}

/// Decoded options shared by `acmePlan` and `acmeIssue`.
///
/// `kind` and `dnsProvider` may be omitted: the project's `open-ssl.json`
/// supplies them and the final defaults are `staging` and the `manual`
/// provider. A flag always wins over the configuration, so ordinary
/// users only ever type the domains.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssueArguments {
    /// Project root that owns `.secrets/open-ssl.json`. `None` uses the process working directory.
    pub project_root: Option<PathBuf>,
    /// ACME directory the request targets. `None` defers to the configuration.
    pub kind: Option<DirectoryKind>,
    /// DNS provider id. `None` defers to the configuration, then to `manual`.
    pub dns_provider: Option<String>,
    /// Identifiers requested from the CA.
    pub identifiers: Vec<String>,
    /// Cloudflare zone id, when the caller manages the zone by id.
    pub dns_zone_id: Option<String>,
    /// Cloudflare zone name, when the caller manages the zone by name.
    pub dns_zone_name: Option<String>,
    /// Account contacts, for example `mailto:ops@example.com`.
    pub contact: Vec<String>,
    /// With the `manual` provider: the action id returned by a prepare run,
    /// resuming that order after the operator placed the records. `None`
    /// prepares a new action instead.
    pub action: Option<String>,
}

/// Report returned by `acmeIssue`.
///
/// A dry run carries the plan, a real run carries the issuance report with the
/// delivered generation, and a manual prepare run carries the typed
/// `actionRequired` descriptor instead of a report. Failure is a structured
/// error, never a silent `blocked`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IssueOutcome {
    /// Whether the call ran as a local-only plan.
    pub dry_run: bool,
    /// Plan produced by a dry run.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plan: Option<IssuePlan>,
    /// Report produced by a real run.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub report: Option<flow::IssueReport>,
    /// Descriptor produced by a manual prepare run, to be resumed with `action`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action_required: Option<flow::ActionRequired>,
}

/// Merge flags, the project configuration, and the defaults into one target.
///
/// Precedence is fixed: flag > `open-ssl.json` > default (`staging`,
/// `manual`). A present but malformed configuration file is an explicit
/// failure; it never degrades into "no configuration".
fn resolve_target(arguments: &IssueArguments) -> open_ssl_core::Result<(ProjectRoot, ResolvedTarget)> {
    let project = resolve_project(arguments)?;
    let config = IssueConfig::load(&project)?;
    let kind = arguments.kind.or(config.as_ref().and_then(|entry| entry.kind)).unwrap_or(DirectoryKind::Staging);
    let dns_provider = arguments
        .dns_provider
        .clone()
        .or_else(|| config.as_ref().and_then(|entry| entry.dns_provider.clone()))
        .unwrap_or_else(|| MANUAL_PROVIDER.to_owned());
    let mut zone_id = arguments.dns_zone_id.clone();
    let mut zone_name = arguments.dns_zone_name.clone();
    if zone_id.is_none()
        && zone_name.is_none()
        && let Some(zone) = config.as_ref().and_then(|entry| entry.zone.clone())
    {
        zone_id = zone.id;
        zone_name = zone.name;
    }
    let contact = if arguments.contact.is_empty() { config.map(|entry| entry.contact).unwrap_or_default() } else { arguments.contact.clone() };
    Ok((project, ResolvedTarget { kind, dns_provider, zone_id, zone_name, contact }))
}

/// Run the local-only plan behind `acmePlan`.
///
/// Only project state and the availability of the provider token are read. It
/// never returns a token, writes a file, or touches DNS.
pub fn run_acme_plan(arguments: &IssueArguments) -> open_ssl_core::Result<IssuePlan> {
    let (project, target) = resolve_target(arguments)?;
    plan_issue(&project, target.kind, &target.dns_provider, &arguments.identifiers)
}

/// Run `acmeIssue`.
///
/// A dry run is exactly [`run_acme_plan`]: no lock, no state, no DNS, no key. A
/// real drive runs the full issuance state machine over the product-owned HTTPS
/// transport and the configured DNS provider. The project lock covers the whole
/// flow, and any failure leaves a structured error with a non-zero exit code at
/// the CLI boundary instead of a silent `blocked` result.
pub fn run_acme_issue(arguments: &IssueArguments, dry_run: bool) -> open_ssl_core::Result<IssueOutcome> {
    let (project, target) = resolve_target(arguments)?;
    issue_with(&project, arguments, &target, dry_run, true)
}

fn issue_with(
    project: &ProjectRoot,
    arguments: &IssueArguments,
    target: &ResolvedTarget,
    dry_run: bool,
    include_project_secrets: bool,
) -> open_ssl_core::Result<IssueOutcome> {
    if dry_run {
        let plan = plan_issue_scoped(project, target.kind, &target.dns_provider, &arguments.identifiers, include_project_secrets)?;
        return Ok(IssueOutcome { dry_run: true, plan: Some(plan), report: None, action_required: None });
    }
    let options = FlowOptions {
        kind: target.kind,
        directory_url: flow::directory_url(target.kind),
        dns_provider: &target.dns_provider,
        identifiers: &arguments.identifiers,
        contact: &target.contact,
        poll_attempts: 40,
        poll_delay: Duration::from_secs(3),
    };
    let transport = HttpsTransport::new();
    let outcome = match target.dns_provider.as_str() {
        CLOUDFLARE_PROVIDER => {
            let zone = resolve_zone(target)?;
            let token = credentials::resolve_dns_token_scoped(project, CLOUDFLARE_PROVIDER, include_project_secrets)?;
            let api_base = Url::parse(DEFAULT_API_BASE)
                .map_err(|error| CoreError::new(ErrorKind::Internal { detail: format!("Cloudflare API base is invalid: {error}") }))?;
            let mut dns = Cloudflare::with_zone(transport.clone(), api_base, token, zone);
            // API providers place records themselves; there is no waiting stage,
            // so an action id can never apply to them.
            FlowOutcome::Report(flow::issue_api(project, &options, transport, &mut dns)?)
        }
        MANUAL_PROVIDER => {
            // 人工路径不经过任何 provider：第一次运行 prepare 落盘指引并返回
            // actionRequired，操作者放好记录后第二次带 `--action <actionId>` 续跑，
            // 由 CA 完成真正的 dns-01 校验。native 层不做终端交互。
            flow::issue_manual(project, &options, transport, arguments.action.as_deref())?
        }
        other => {
            return Err(invalid_argument(format!(
                "`acme-issue` can drive the `{CLOUDFLARE_PROVIDER}` and `{MANUAL_PROVIDER}` providers only, not `{other}`"
            )));
        }
    };
    match outcome {
        FlowOutcome::Report(report) => Ok(IssueOutcome { dry_run: false, plan: None, report: Some(report), action_required: None }),
        FlowOutcome::ActionRequired(action) => Ok(IssueOutcome { dry_run: false, plan: None, report: None, action_required: Some(action) }),
    }
}

/// The zone must be configured (in `open-ssl.json`) or passed explicitly; the
/// adapter never guesses it from the challenge name. Exactly one of id and
/// name may be present.
fn resolve_zone(target: &ResolvedTarget) -> open_ssl_core::Result<Zone> {
    match (target.zone_id.as_deref(), target.zone_name.as_deref()) {
        (Some(id), None) => Zone::id(id),
        (None, Some(name)) => Zone::name(name),
        (Some(_), Some(_)) => Err(invalid_argument("the `zone` must give exactly one of `id` and `name`")),
        (None, None) => Err(invalid_argument(
            "the cloudflare provider needs a zone: set `zone.name` or `zone.id` in `open-ssl.json`, or pass `--dns-zone-name` / `--dns-zone-id`",
        )),
    }
}

fn resolve_project(arguments: &IssueArguments) -> open_ssl_core::Result<ProjectRoot> {
    match &arguments.project_root {
        Some(path) => ProjectRoot::new(path),
        None => ProjectRoot::from_current_dir(),
    }
}

fn invalid_argument(message: impl Into<String>) -> CoreError {
    CoreError::new(ErrorKind::InvalidArgument { detail: message.into() })
}

fn napi_error(error: Error) -> CoreError {
    CoreError::new(ErrorKind::Internal { detail: error.to_string() })
}

fn issue_object(arg: Option<JsValue>, capability: &str) -> std::result::Result<JsValue, CoreError> {
    let object = arg.ok_or_else(|| invalid_argument(format!("`{capability}` requires an options object")))?;
    if object.type_of().map_err(napi_error)? != wae::sys::napi_object {
        return Err(invalid_argument(format!("`{capability}` options must be an object")));
    }
    Ok(object)
}

fn issue_arguments(object: JsValue) -> std::result::Result<IssueArguments, CoreError> {
    let project_root = optional_project_root(object)?;
    // `kind` and `dnsProvider` may be omitted; the project configuration and
    // then the defaults supply them.
    let kind = optional_string_prop(object, "kind").map_err(napi_error)?.as_deref().map(directory_kind).transpose()?;
    let dns_provider = optional_string_prop(object, "dnsProvider").map_err(napi_error)?;
    let identifiers = string_array(object, "identifiers")?;
    let dns_zone_id = optional_string_prop(object, "dnsZoneId").map_err(napi_error)?;
    let dns_zone_name = optional_string_prop(object, "dnsZoneName").map_err(napi_error)?;
    let contact = optional_string_array(object, "contact")?;
    let action = optional_string_prop(object, "action").map_err(napi_error)?;
    Ok(IssueArguments { project_root, kind, dns_provider, identifiers, dns_zone_id, dns_zone_name, contact, action })
}

/// `contact` may be omitted; a present value must be an array of strings.
fn optional_string_array(object: JsValue, name: &str) -> std::result::Result<Vec<String>, CoreError> {
    let value = object.get_named(name).map_err(napi_error)?;
    if value.is_undefined().map_err(napi_error)? {
        return Ok(Vec::new());
    }
    string_array(object, name)
}

/// `projectRoot` may be omitted, but a present value must be a usable string:
/// a malformed value never falls back to the working directory silently.
fn optional_project_root(object: JsValue) -> std::result::Result<Option<PathBuf>, CoreError> {
    let value = object.get_named("projectRoot").map_err(napi_error)?;
    if value.is_undefined().map_err(napi_error)? {
        return Ok(None);
    }
    if value.type_of().map_err(napi_error)? != wae::sys::napi_string {
        return Err(invalid_argument("`projectRoot` must be a string"));
    }
    let path = value.as_string().map_err(napi_error)?;
    if path.trim().is_empty() {
        return Err(invalid_argument("`projectRoot` must not be empty"));
    }
    Ok(Some(PathBuf::from(path)))
}

fn directory_kind(value: &str) -> std::result::Result<DirectoryKind, CoreError> {
    match value.trim() {
        "staging" => Ok(DirectoryKind::Staging),
        "production" => Ok(DirectoryKind::Production),
        other => Err(invalid_argument(format!("`kind` must be `staging` or `production`, not `{other}`"))),
    }
}

#[allow(dead_code)]
fn required_string(object: JsValue, name: &str) -> std::result::Result<String, CoreError> {
    let value = object.get_named(name).map_err(napi_error)?;
    if value.type_of().map_err(napi_error)? != wae::sys::napi_string {
        return Err(invalid_argument(format!("`{name}` must be a string")));
    }
    let text = value.as_string().map_err(napi_error)?;
    if text.trim().is_empty() {
        return Err(invalid_argument(format!("`{name}` must not be empty")));
    }
    Ok(text)
}

fn required_bool(object: JsValue, name: &str) -> std::result::Result<bool, CoreError> {
    let value = object.get_named(name).map_err(napi_error)?;
    if value.type_of().map_err(napi_error)? != wae::sys::napi_boolean {
        return Err(invalid_argument(format!("`{name}` must be a boolean")));
    }
    value.as_bool().map_err(napi_error)
}

/// Read a string array through property lookup, because the N-API value helpers
/// expose element writes but no element reads.
fn string_array(object: JsValue, name: &str) -> std::result::Result<Vec<String>, CoreError> {
    let not_an_array = || invalid_argument(format!("`{name}` must be an array of strings"));
    let value = object.get_named(name).map_err(napi_error)?;
    if value.type_of().map_err(napi_error)? != wae::sys::napi_object {
        return Err(not_an_array());
    }
    let length = value.get_named("length").and_then(JsValue::as_i64).map_err(|_| not_an_array())?;
    let mut items = Vec::new();
    for index in 0..length {
        let item = value.get_named(&index.to_string()).map_err(napi_error)?;
        if item.type_of().map_err(napi_error)? != wae::sys::napi_string {
            return Err(not_an_array());
        }
        items.push(item.as_string().map_err(napi_error)?);
    }
    Ok(items)
}

/// Audit parameters describe the effective target, not the raw flags: they
/// carry the merged kind, provider, zone, and contacts.
fn issue_params(target: &ResolvedTarget, identifiers: &[String], dry_run: Option<bool>) -> Value {
    let mut params = json!({
        "kind": target.kind.as_str(),
        "dnsProvider": &target.dns_provider,
        "identifiers": identifiers,
        "contact": &target.contact,
    });
    if let Some(object) = params.as_object_mut() {
        if let Some(id) = &target.zone_id {
            object.insert("dnsZoneId".to_owned(), Value::String(id.clone()));
        }
        if let Some(name) = &target.zone_name {
            object.insert("dnsZoneName".to_owned(), Value::String(name.clone()));
        }
    }
    if let (Some(dry_run), Some(object)) = (dry_run, params.as_object_mut()) {
        object.insert("dryRun".to_owned(), Value::Bool(dry_run));
    }
    params
}

/// Target summary: identifiers, directory, and provider only. No token and no path.
fn plan_summary(target: &ResolvedTarget, identifiers: &[String]) -> String {
    format!("{} identifier(s) against the {} directory via {}", identifiers.len(), target.kind.as_str(), target.dns_provider)
}

fn issue_summary(target: &ResolvedTarget, identifiers: &[String], outcome: &IssueOutcome) -> String {
    let base = plan_summary(target, identifiers);
    match (&outcome.report, &outcome.action_required) {
        (Some(report), _) => format!("{base}: delivered generation {}", report.generation),
        (None, Some(action)) => format!("{base}: action {} awaiting manual DNS", action.action_id),
        (None, None) => format!("{base}: dry run"),
    }
}

#[function(js_name = "acmePlan")]
fn acme_plan(ctx: CallContext) -> Result<JsValue> {
    let object = issue_object(object_arg(&ctx)?, "acmePlan").map_err(core_error)?;
    let arguments = issue_arguments(object).map_err(core_error)?;
    let (project, target) = resolve_target(&arguments).map_err(core_error)?;
    let params = issue_params(&target, &arguments.identifiers, None);
    let plan = audit::run(capability_ids::ACME_PLAN, Mode::DryRun, params, || {
        let plan = plan_issue(&project, target.kind, &target.dns_provider, &arguments.identifiers)?;
        Ok((plan, Summary::new(arguments.identifiers.len() as u64, plan_summary(&target, &arguments.identifiers))))
    });
    // Tuning surface: prints the runtime profile to stderr only when
    // `OPEN_SSL_PERF=1`, never affecting the product's own output.
    open_ssl_core::perf::maybe_report_stderr();
    let plan = plan.map_err(core_error)?;
    value_to_js(&ctx, &plan)
}

#[function(js_name = "acmeIssue")]
fn acme_issue(ctx: CallContext) -> Result<JsValue> {
    let object = issue_object(object_arg(&ctx)?, "acmeIssue").map_err(core_error)?;
    let arguments = issue_arguments(object).map_err(core_error)?;
    let dry_run = required_bool(object, "dryRun").map_err(core_error)?;
    let (project, target) = resolve_target(&arguments).map_err(core_error)?;
    let mode = if dry_run { Mode::DryRun } else { Mode::Execute };
    let params = issue_params(&target, &arguments.identifiers, Some(dry_run));
    let outcome = audit::run(capability_ids::ACME_ISSUE, mode, params, || {
        let outcome = issue_with(&project, &arguments, &target, dry_run, true)?;
        let summary = Summary::new(arguments.identifiers.len() as u64, issue_summary(&target, &arguments.identifiers, &outcome));
        Ok((outcome, summary))
    });
    open_ssl_core::perf::maybe_report_stderr();
    let outcome = outcome.map_err(core_error)?;
    value_to_js(&ctx, &outcome)
}

/// Resolve the project root from an optional options object.
fn project_from(object: Option<JsValue>) -> std::result::Result<ProjectRoot, CoreError> {
    let path = match object {
        Some(object) => optional_project_root(object)?,
        None => None,
    };
    match path {
        Some(path) => ProjectRoot::new(path),
        None => ProjectRoot::from_current_dir(),
    }
}

fn required_object(ctx: &CallContext, capability: &str) -> std::result::Result<JsValue, CoreError> {
    let object = object_arg(ctx).map_err(napi_error)?;
    issue_object(object, capability)
}

#[function(js_name = "csrCreate")]
fn csr_create(ctx: CallContext) -> Result<JsValue> {
    let object = required_object(&ctx, "csrCreate").map_err(core_error)?;
    let options = csr_options(object).map_err(core_error)?;
    let params = json!({
        "commonName": &options.common_name,
        "sans": options.dns_names.len() + options.ip_addresses.len() + options.emails.len() + options.uris.len(),
        "keyAlgorithm": options.key_algorithm.clone().unwrap_or_else(|| "p256".to_owned()),
    });
    let detail = audit::run(capability_ids::CSR_CREATE, Mode::Execute, params, || {
        let store = Store::open_default()?;
        let detail = csrs::create(&store, &options)?;
        Ok((detail, Summary::new(1, format!("CSR {}", options.common_name))))
    });
    let detail = detail.map_err(core_error)?;
    value_to_js(&ctx, &detail)
}

/// Decode the rich CSR form from the N-API object.
fn csr_options(object: JsValue) -> std::result::Result<CsrOptions, CoreError> {
    Ok(CsrOptions {
        common_name: required_string(object, "commonName")?,
        organization: optional_string_prop(object, "organization").map_err(napi_error)?,
        organizational_unit: optional_string_prop(object, "organizationalUnit").map_err(napi_error)?,
        country: optional_string_prop(object, "country").map_err(napi_error)?,
        state: optional_string_prop(object, "state").map_err(napi_error)?,
        locality: optional_string_prop(object, "locality").map_err(napi_error)?,
        email_address: optional_string_prop(object, "emailAddress").map_err(napi_error)?,
        dns_names: optional_string_array(object, "dnsNames")?,
        ip_addresses: optional_string_array(object, "ipAddresses")?,
        emails: optional_string_array(object, "emails")?,
        uris: optional_string_array(object, "uris")?,
        key_algorithm: optional_string_prop(object, "keyAlgorithm").map_err(napi_error)?,
        key_usages: optional_string_list(object, "keyUsages")?,
        extended_key_usages: optional_string_list(object, "extendedKeyUsages")?,
    })
}

/// `name` may be omitted; a present value must be an array of strings.
fn optional_string_list(object: JsValue, name: &str) -> std::result::Result<Option<Vec<String>>, CoreError> {
    let value = object.get_named(name).map_err(napi_error)?;
    if value.is_undefined().map_err(napi_error)? {
        return Ok(None);
    }
    string_array(object, name).map(Some)
}

#[function(js_name = "csrList")]
fn csr_list(ctx: CallContext) -> Result<JsValue> {
    let items = audit::run(capability_ids::CSR_LIST, Mode::DryRun, Value::Null, || {
        let store = Store::open_default()?;
        let items = csrs::list(&store)?;
        let count = items.len() as u64;
        Ok((items, Summary::new(count, "certificate signing requests")))
    });
    let items = items.map_err(core_error)?;
    value_to_js(&ctx, &items)
}

#[function(js_name = "csrInspect")]
fn csr_inspect(ctx: CallContext) -> Result<JsValue> {
    let object = required_object(&ctx, "csrInspect").map_err(core_error)?;
    let id = required_string(object, "id").map_err(core_error)?;
    let params = json!({ "id": &id });
    let detail = audit::run(capability_ids::CSR_INSPECT, Mode::DryRun, params, || {
        let store = Store::open_default()?;
        let detail = csrs::inspect(&store, &id)?;
        Ok((detail, Summary::new(1, format!("CSR {id}"))))
    });
    let detail = detail.map_err(core_error)?;
    value_to_js(&ctx, &detail)
}

#[function(js_name = "csrDelete")]
fn csr_delete(ctx: CallContext) -> Result<JsValue> {
    let object = required_object(&ctx, "csrDelete").map_err(core_error)?;
    let id = required_string(object, "id").map_err(core_error)?;
    let params = json!({ "id": &id });
    let record = audit::run(capability_ids::CSR_DELETE, Mode::Execute, params, || {
        let store = Store::open_default()?;
        let record = csrs::delete(&store, &id)?;
        Ok((record, Summary::new(1, format!("delete CSR {id}"))))
    });
    let record = record.map_err(core_error)?;
    value_to_js(&ctx, &json!({ "ok": true, "deleted": record.id }))
}

#[function(js_name = "apiKeyList")]
fn api_key_list(ctx: CallContext) -> Result<JsValue> {
    let items: Vec<ApiKeySummary> = audit::run(capability_ids::API_KEY_LIST, Mode::DryRun, Value::Null, || {
        let items = credentials::global_api_keys()?;
        let count = items.len() as u64;
        Ok((items, Summary::new(count, "provider API keys")))
    })
    .map_err(core_error)?;
    value_to_js(&ctx, &items)
}

#[function(js_name = "apiKeySet")]
fn api_key_set(ctx: CallContext) -> Result<JsValue> {
    let object = required_object(&ctx, "apiKeySet").map_err(core_error)?;
    let provider = required_string(object, "provider").map_err(core_error)?;
    let token = required_string(object, "token").map_err(core_error)?;
    // The token is deliberately absent from the audit parameters.
    let params = json!({ "provider": &provider });
    let summary = audit::run(capability_ids::API_KEY_SET, Mode::Execute, params, || {
        let summary = credentials::set_global_api_key(&provider, &token)?;
        Ok((summary, Summary::new(1, format!("set API key for {provider}"))))
    });
    let summary = summary.map_err(core_error)?;
    value_to_js(&ctx, &summary)
}

#[function(js_name = "apiKeyDelete")]
fn api_key_delete(ctx: CallContext) -> Result<JsValue> {
    let object = required_object(&ctx, "apiKeyDelete").map_err(core_error)?;
    let provider = required_string(object, "provider").map_err(core_error)?;
    let params = json!({ "provider": &provider });
    let deleted = audit::run(capability_ids::API_KEY_DELETE, Mode::Execute, params, || {
        credentials::delete_global_api_key(&provider)?;
        Ok((provider.clone(), Summary::new(1, format!("delete API key for {provider}"))))
    });
    let provider = deleted.map_err(core_error)?;
    value_to_js(&ctx, &json!({ "ok": true, "provider": provider }))
}

#[function(js_name = "certificateList")]
fn certificate_list(ctx: CallContext) -> Result<JsValue> {
    let project = project_from(object_arg(&ctx)?).map_err(core_error)?;
    let value = audit::run(capability_ids::CERTIFICATE_LIST, Mode::DryRun, Value::Null, || {
        let delivery = Delivery::new(&project);
        let items = delivery.summaries()?;
        let current = delivery.current()?.map(|generation| generation.id);
        Ok((json!({ "items": items, "current": current }), Summary::new(items.len() as u64, "certificate generations")))
    });
    let value = value.map_err(core_error)?;
    value_to_js(&ctx, &value)
}

register_module![
    version,
    capabilities,
    invoke,
    open_gui,
    pump_events,
    close_gui,
    is_gui_open,
    serve_harness,
    configure_audit,
    audit_query,
    acme_plan,
    acme_issue,
    csr_create,
    csr_list,
    csr_inspect,
    csr_delete,
    api_key_list,
    api_key_set,
    api_key_delete,
    certificate_list
];

#[cfg(test)]
mod tests {
    use open_ssl_core::ErrorCode;

    use super::*;

    #[test]
    fn missing_gui_runtime_dependencies_map_to_dependency_blocked() {
        for code in GUI_DEPENDENCY_CODES {
            let mapped = webview_error(WebViewError::host(code, "load_libraries", "missing dependency"));
            assert_eq!(mapped.code(), ErrorCode::DependencyBlocked);
            assert_eq!(mapped.capability(), Some(capability_ids::GUI));
        }
    }

    #[test]
    fn other_host_failures_stay_plain_domain_errors() {
        let mapped = webview_error(WebViewError::host("create_window_failed", "create_window", "boom"));
        assert_eq!(mapped.code(), ErrorCode::Internal);
    }

    #[test]
    fn capability_report_lists_gui_and_reasons_for_unavailable_rows() {
        let report = capability_report();
        let gui = report.get(capability_ids::GUI).expect("gui row");
        assert!(gui.is_available());
        assert!(report.notes.iter().any(|note| note.contains("dependency_blocked")));
        for id in [
            capability_ids::CSR_CREATE,
            capability_ids::CSR_LIST,
            capability_ids::CSR_INSPECT,
            capability_ids::CSR_DELETE,
            capability_ids::API_KEY_LIST,
            capability_ids::API_KEY_SET,
            capability_ids::API_KEY_DELETE,
            capability_ids::CERTIFICATE_LIST,
        ] {
            assert!(report.get(id).unwrap_or_else(|| panic!("missing capability row: {id}")).is_available());
        }
        for id in [capability_ids::HOST_INSTALL, capability_ids::HOST_UNINSTALL, capability_ids::REMOTE_AGENT] {
            let item = report.get(id).unwrap_or_else(|| panic!("missing capability row: {id}"));
            assert!(!item.is_available());
            assert!(!item.reason.is_empty());
            assert!(!item.detail.is_empty());
        }
    }

    #[test]
    fn invoke_refuses_every_domain_capability_with_its_stable_code() {
        for id in [
            capability_ids::CERTIFICATE_INSPECT,
            capability_ids::CERTIFICATE_ISSUE,
            capability_ids::CA_CREATE,
            capability_ids::PRIVATE_KEY_STORE,
            capability_ids::REMOTE_AGENT,
        ] {
            let error = invoke_error(id);
            assert_eq!(error.code(), ErrorCode::NotImplemented);
            assert_eq!(error.capability(), Some(id));
        }
    }

    #[test]
    fn gui_ipc_routes_csr_and_api_key_requests() {
        let root = std::env::temp_dir().join(format!("open-ssl-ipc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("temp project");
        let mut ipc = HostIpc {
            project: ProjectRoot::new(&root).expect("project root"),
            data_dir: Some(root.join("data")),
            include_project_secrets: false,
        };

        let created = ipc_call(&mut ipc, r#"{"type":"csr.create","rid":"r1","commonName":"gui.example.com","dnsNames":["gui.example.com"]}"#);
        assert_eq!(created["ok"], true);
        assert_eq!(created["rid"], "r1");
        let id = created["data"]["id"].as_str().expect("id").to_owned();

        let listed = ipc_call(&mut ipc, r#"{"type":"csr.list"}"#);
        assert_eq!(listed["data"][0]["id"], id.as_str());
        let inspected = ipc_call(&mut ipc, &format!(r#"{{"type":"csr.inspect","id":"{id}"}}"#));
        assert!(inspected["data"]["requestPem"].as_str().expect("pem").contains("BEGIN CERTIFICATE REQUEST"));
        let deleted = ipc_call(&mut ipc, &format!(r#"{{"type":"csr.delete","id":"{id}"}}"#));
        assert_eq!(deleted["ok"], true);

        let key = ipc_call(&mut ipc, r#"{"type":"apiKey.set","provider":"cloudflare","token":"0123456789abcdef"}"#);
        assert_eq!(key["data"]["tokenPreview"], "****cdef");
        let keys = ipc_call(&mut ipc, r#"{"type":"apiKey.list"}"#);
        assert_eq!(keys["data"][0]["tokenPreview"], "****cdef");
        let _ = std::fs::remove_dir_all(root);
    }

    /// Call one page request with a sink that discards late replies.
    fn ipc_call(ipc: &mut HostIpc, message: &str) -> Value {
        let sink = wae::webview::IpcSink::new(|_| Ok(()));
        reply_data(ipc.on_ipc(message, &sink))
    }

    fn reply_data(outcome: IpcOutcome) -> Value {
        if let IpcOutcome::ReplyToPage(text) = outcome {
            return serde_json::from_str(&text).expect("page reply json");
        }
        panic!("expected a page reply");
    }

    #[test]
    fn invoke_rejects_unknown_and_meta_capabilities_as_usage_errors() {
        assert_eq!(invoke_error("not-a-capability").code(), ErrorCode::InvalidArgument);
        assert_eq!(invoke_error(capability_ids::CAPABILITIES).code(), ErrorCode::InvalidArgument);
        assert!(invoke_error(capability_ids::CAPABILITIES).capability().is_none());
    }

    #[test]
    fn core_error_carries_structured_code_and_detail() {
        let error = core_error(CoreError::new(ErrorKind::InvalidArgument { detail: "bad input".to_owned() }));
        assert_eq!(error.code_name(), Some("invalid_argument"));
        assert_eq!(error.message(), "bad input");
        assert!(!error.message().contains("wae.error:"));
        let detail = error.detail_value().expect("structured detail");
        assert!(detail.get("platform").and_then(Value::as_str).is_some());
        assert!(detail.get("capability").is_some());
    }

    #[test]
    fn capability_error_is_a_refusal_without_text_protocol() {
        let error = core_error(CoreError::new(ErrorKind::NotImplemented {
            capability: Some("acme-issue".to_owned()),
            detail: "not yet covered".to_owned(),
        }));
        assert!(error.is_refusal());
        assert_eq!(error.code_name(), Some("not_implemented"));
        assert_eq!(error.message(), "not yet covered");
        assert!(!error.message().contains("wae.error:"));
        let detail = error.detail_value().expect("structured detail");
        assert_eq!(detail.get("capability").and_then(Value::as_str), Some("acme-issue"));
    }
}
