//! Cloudflare account access and the lifecycle of named tunnels.
//!
//! Access comes from "Sign in to Cloudflare" (an origin cert scoped to one
//! zone, obtained in the browser) or, for headless use, an API token. With it
//! coulson creates tunnels and routes hostnames to them; tunnels imported from
//! a tunnel token belong to the user and are never deleted on Cloudflare.
//!
//! Tunnel state changes are serialized: one lock per app and one for the
//! global tunnel, held across the Cloudflare calls, so a concurrent mode
//! change always acts on the state the previous change left behind.

use std::sync::Arc;
use std::time::Instant;

use reqwest::Method;
use serde_json::json;

use crate::credentials;
use crate::domain::{AppSpec, TunnelMode};
use crate::service::{app_get_by_id, ServiceError};
use crate::tunnel::{self, cf_login};
use crate::SharedState;

pub const ZONE_NAME: &str = "cf.zone_name";
pub const ACCOUNT_ID: &str = "cf.account_id";
pub const GLOBAL_ORIGIN: &str = "named_tunnel.origin";

/// Global tunnel settings, all cleared when it is destroyed or forgotten.
/// `account_id`, `zone_id` and `dns_record_id` are only written by older
/// versions and cleared here for tidiness.
const GLOBAL_KEYS: [&str; 6] = [
    "named_tunnel.credentials",
    "named_tunnel.domain",
    "named_tunnel.account_id",
    "named_tunnel.zone_id",
    "named_tunnel.dns_record_id",
    GLOBAL_ORIGIN,
];

fn internal(e: impl std::fmt::Display) -> ServiceError {
    ServiceError::Internal(e.to_string())
}

fn setting(state: &SharedState, key: &str) -> Option<String> {
    state.store.get_setting(key).ok().flatten()
}

fn clear_setting(state: &SharedState, key: &str) {
    if let Err(e) = state.store.delete_setting(key) {
        tracing::warn!(error = %e, key, "failed to delete setting");
    }
}

// ---------------------------------------------------------------------------
// Locks
// ---------------------------------------------------------------------------

/// Serialize tunnel changes for one app.
pub async fn lock_app(state: &SharedState, app_id: i64) -> tokio::sync::OwnedMutexGuard<()> {
    let lock = state
        .app_tunnel_locks
        .lock()
        .entry(app_id)
        .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
        .clone();
    lock.lock_owned().await
}

/// Serialize changes to the global tunnel.
pub async fn lock_global(state: &SharedState) -> tokio::sync::OwnedMutexGuard<()> {
    state.global_tunnel_lock.clone().lock_owned().await
}

// ---------------------------------------------------------------------------
// Access
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct SignedInZone {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone)]
pub struct CfAuth {
    pub token: String,
    pub account_id: String,
    /// The one zone a browser sign-in covers (`None` for an API token,
    /// which looks zones up per hostname).
    pub zone: Option<SignedInZone>,
}

async fn zone_name(token: &str, zone_id: &str) -> anyhow::Result<String> {
    let (status, body) =
        cf_login::cf_call(token, Method::GET, &format!("/zones/{zone_id}"), None).await?;
    body.pointer("/result/name")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .ok_or_else(|| anyhow::anyhow!("cannot read zone {zone_id} ({status}): {body}"))
}

/// Current Cloudflare access, preferring a browser sign-in.
pub async fn auth(state: &SharedState) -> Result<Option<CfAuth>, ServiceError> {
    if let Some(pem) = credentials::get_origin_cert().map_err(internal)? {
        let cert = cf_login::decode_origin_cert(&pem).map_err(internal)?;
        let name = match setting(state, ZONE_NAME) {
            Some(n) => n,
            None => {
                let n = zone_name(&cert.api_token, &cert.zone_id).await?;
                let _ = state.store.set_setting(ZONE_NAME, &n);
                n
            }
        };
        return Ok(Some(CfAuth {
            token: cert.api_token,
            account_id: cert.account_id,
            zone: Some(SignedInZone {
                id: cert.zone_id,
                name,
            }),
        }));
    }
    let Some(token) = credentials::get_api_token().map_err(internal)? else {
        return Ok(None);
    };
    let account_id = match setting(state, ACCOUNT_ID) {
        Some(a) => a,
        None => {
            let a = tunnel::named::resolve_account_id(&token).await?;
            let _ = state.store.set_setting(ACCOUNT_ID, &a);
            a
        }
    };
    Ok(Some(CfAuth {
        token,
        account_id,
        zone: None,
    }))
}

pub async fn require_auth(state: &SharedState) -> Result<CfAuth, ServiceError> {
    auth(state).await?.ok_or_else(|| {
        ServiceError::InvalidParams(
            "not signed in to Cloudflare; run `coulson tunnel login`".to_string(),
        )
    })
}

/// Zone that `hostname` (possibly `*.`-prefixed) lives in. A browser sign-in
/// covers exactly one zone, so hostnames outside it are refused up front.
pub async fn zone_for(auth: &CfAuth, hostname: &str) -> Result<String, ServiceError> {
    let bare = hostname.trim_start_matches("*.");
    match &auth.zone {
        Some(z) => {
            if bare == z.name || bare.ends_with(&format!(".{}", z.name)) {
                Ok(z.id.clone())
            } else {
                Err(ServiceError::InvalidParams(format!(
                    "{hostname} is not under {}, the domain you signed in to Cloudflare with",
                    z.name
                )))
            }
        }
        None => Ok(tunnel::named::find_zone_id(&auth.token, bare).await?),
    }
}

/// Point `hostname` at the tunnel (Cloudflare creates the proxied CNAME).
/// An existing record for the hostname is not overwritten.
pub async fn route_hostname(
    auth: &CfAuth,
    zone_id: &str,
    tunnel_id: &str,
    hostname: &str,
) -> Result<(), ServiceError> {
    let (status, body) = cf_login::route_dns(&auth.token, zone_id, tunnel_id, hostname).await?;
    if !status.is_success() || body.get("success").and_then(|v| v.as_bool()) == Some(false) {
        return Err(route_error(hostname, status, &body));
    }
    Ok(())
}

/// Cloudflare error code for "an A, AAAA or CNAME record with that host
/// already exists".
const CF_RECORD_EXISTS: i64 = 1003;

fn route_error(
    hostname: &str,
    status: reqwest::StatusCode,
    body: &serde_json::Value,
) -> ServiceError {
    let errors = body
        .get("errors")
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or_default();
    if errors
        .iter()
        .any(|e| e.get("code").and_then(|c| c.as_i64()) == Some(CF_RECORD_EXISTS))
    {
        return ServiceError::InvalidParams(format!(
            "{hostname} already has a DNS record on Cloudflare. \
             Delete it in the Cloudflare dashboard (DNS > Records), then try again."
        ));
    }
    let messages: Vec<&str> = errors
        .iter()
        .filter_map(|e| e.get("message").and_then(|m| m.as_str()))
        .collect();
    let detail = if messages.is_empty() {
        body.to_string()
    } else {
        messages.join("; ")
    };
    internal(format!(
        "failed to route {hostname} to the tunnel ({status}): {detail}"
    ))
}

/// Delete the DNS records for `hostname` that point at this tunnel. Records
/// pointing anywhere else are left alone.
pub async fn delete_tunnel_dns(
    auth: &CfAuth,
    zone_id: &str,
    hostname: &str,
    tunnel_id: &str,
) -> Result<(), ServiceError> {
    let target = format!("{tunnel_id}.cfargotunnel.com");
    let mut url = reqwest::Url::parse("https://x/").expect("static url");
    url.query_pairs_mut()
        .append_pair("type", "CNAME")
        .append_pair("name", hostname);
    let path = format!("/zones/{zone_id}/dns_records?{}", url.query().unwrap_or(""));
    let (status, body) = cf_login::cf_call(&auth.token, Method::GET, &path, None).await?;
    let records = body
        .get("result")
        .and_then(|v| v.as_array())
        .ok_or_else(|| {
            internal(format!(
                "cannot list DNS records for {hostname} ({status}): {body}"
            ))
        })?;
    for record in records {
        if record.get("content").and_then(|v| v.as_str()) != Some(target.as_str()) {
            continue;
        }
        let Some(id) = record.get("id").and_then(|v| v.as_str()) else {
            continue;
        };
        tunnel::named::delete_dns_record(&auth.token, zone_id, id).await?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Sign in / out
// ---------------------------------------------------------------------------

pub struct LoginSession {
    pub browser_url: String,
    pub started: Instant,
    /// `None` while waiting; `Some(Err)` when the sign-in failed.
    pub outcome: Option<Result<(), String>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for LoginSession {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Start a browser sign-in; returns the URL to open. A pending one is replaced.
pub fn login_start(state: &SharedState) -> String {
    let req = cf_login::login_request();
    let url = req.browser_url.clone();
    let shared = state.clone();
    let task = tokio::spawn(async move {
        let result = async {
            let pem = cf_login::wait_for_cert(&req).await?;
            finish_login(&shared, &pem).await
        }
        .await
        .map_err(|e| e.to_string());
        if let Some(session) = shared.cf_login.lock().as_mut() {
            session.outcome = Some(result);
        }
        let _ = shared.change_tx.send("cloudflare".to_string());
    });
    *state.cf_login.lock() = Some(LoginSession {
        browser_url: url.clone(),
        started: Instant::now(),
        outcome: None,
        task,
    });
    url
}

async fn finish_login(state: &SharedState, pem: &str) -> anyhow::Result<()> {
    let cert = cf_login::decode_origin_cert(pem)?;
    let name = zone_name(&cert.api_token, &cert.zone_id).await?;
    credentials::store_origin_cert(pem)?;
    // A browser sign-in replaces any API token, so access has one source.
    credentials::delete_api_token()?;
    state.store.set_setting(ZONE_NAME, &name)?;
    state.store.set_setting(ACCOUNT_ID, &cert.account_id)?;
    tracing::info!(zone = %name, "signed in to Cloudflare");
    Ok(())
}

/// Headless alternative to the browser: a verified API token.
pub async fn login_with_api_token(
    state: &SharedState,
    token: &str,
    account_id: Option<&str>,
) -> Result<(), ServiceError> {
    let (status, body) = cf_login::cf_call(token, Method::GET, "/user/tokens/verify", None).await?;
    if body.get("success").and_then(|v| v.as_bool()) != Some(true) {
        return Err(ServiceError::InvalidParams(format!(
            "Cloudflare API token verification failed ({status}): {body}"
        )));
    }
    let account_id = match account_id.map(str::trim).filter(|a| !a.is_empty()) {
        Some(a) => a.to_string(),
        None => tunnel::named::resolve_account_id(token).await?,
    };
    credentials::store_api_token(token).map_err(internal)?;
    credentials::delete_origin_cert().map_err(internal)?;
    clear_setting(state, ZONE_NAME);
    state
        .store
        .set_setting(ACCOUNT_ID, &account_id)
        .map_err(internal)?;
    Ok(())
}

/// Forget Cloudflare access. Tunnels keep running: they use their own
/// credentials; only creating, routing and deleting needs access.
pub fn logout(state: &SharedState) -> Result<(), ServiceError> {
    state.cf_login.lock().take();
    credentials::delete_origin_cert().map_err(internal)?;
    credentials::delete_api_token().map_err(internal)?;
    clear_setting(state, ZONE_NAME);
    clear_setting(state, ACCOUNT_ID);
    Ok(())
}

/// Sign-in state. Only touches the network to learn the zone name of a
/// sign-in that has not recorded it yet (e.g. a fresh database).
pub async fn status(state: &SharedState) -> Result<serde_json::Value, ServiceError> {
    let has_cert = credentials::get_origin_cert().map_err(internal)?.is_some();
    if has_cert && setting(state, ZONE_NAME).is_none() {
        if let Err(e) = auth(state).await {
            tracing::warn!(error = %e, "cannot read the signed-in Cloudflare zone");
        }
    }
    let method = if has_cert {
        Some("browser")
    } else if credentials::get_api_token().map_err(internal)?.is_some() {
        Some("api_token")
    } else {
        None
    };
    let login = state.cf_login.lock();
    let (pending, error) = match login.as_ref() {
        Some(s) => match &s.outcome {
            None => (s.started.elapsed().as_secs() < 15 * 60, None),
            Some(Err(e)) => (false, Some(e.clone())),
            Some(Ok(())) => (false, None),
        },
        None => (false, None),
    };
    Ok(json!({
        "signed_in": method.is_some(),
        "method": method,
        "zone_name": setting(state, ZONE_NAME),
        "account_id": setting(state, ACCOUNT_ID),
        "login_pending": pending,
        "login_url": login.as_ref().filter(|_| pending).map(|s| s.browser_url.clone()),
        "login_error": error,
    }))
}

// ---------------------------------------------------------------------------
// Origin: who made a tunnel
// ---------------------------------------------------------------------------

/// Only tunnels coulson created are deleted on Cloudflare; imported ones
/// (from a tunnel token) belong to the user and are only forgotten.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelOrigin {
    Created,
    Imported,
}

pub fn app_origin_key(app_id: i64) -> String {
    format!("app_tunnel.origin.{app_id}")
}

/// Record the origin of `tunnel_id` under `key` (one per app, one global).
pub fn set_origin(state: &SharedState, key: &str, origin: TunnelOrigin, tunnel_id: &str) {
    let tag = match origin {
        TunnelOrigin::Created => "created",
        TunnelOrigin::Imported => "imported",
    };
    if let Err(e) = state.store.set_setting(key, &format!("{tag}:{tunnel_id}")) {
        tracing::warn!(error = %e, key, "failed to record tunnel origin");
    }
}

/// The recorded origin, if it is for this very tunnel.
pub fn recorded_origin(state: &SharedState, key: &str, tunnel_id: &str) -> Option<TunnelOrigin> {
    let value = setting(state, key)?;
    let (tag, id) = value.split_once(':')?;
    if id != tunnel_id {
        return None;
    }
    match tag {
        "created" => Some(TunnelOrigin::Created),
        "imported" => Some(TunnelOrigin::Imported),
        _ => None,
    }
}

/// Origin of a tunnel from before origins were recorded. Credentials coulson
/// created through the API have always carried `<id>.cfargotunnel.com` as
/// hostname; ones decoded from a tunnel token an empty one.
pub fn legacy_origin(creds: &tunnel::TunnelCredentials) -> TunnelOrigin {
    if creds.hostname.is_empty() {
        TunnelOrigin::Imported
    } else {
        TunnelOrigin::Created
    }
}

fn origin_of(state: &SharedState, key: &str, creds: &tunnel::TunnelCredentials) -> TunnelOrigin {
    recorded_origin(state, key, &creds.tunnel_id).unwrap_or_else(|| legacy_origin(creds))
}

fn cf_step_failed(step: &str, tunnel_id: &str, e: ServiceError) -> ServiceError {
    internal(format!(
        "{step} for tunnel {tunnel_id} failed: {e}; local records were kept, retry destroy"
    ))
}

#[derive(Debug, Default)]
pub struct Teardown {
    pub deleted_on_cloudflare: bool,
    pub warnings: Vec<String>,
}

impl Teardown {
    pub fn to_json(&self) -> serde_json::Value {
        json!({
            "torn_down": true,
            "deleted_on_cloudflare": self.deleted_on_cloudflare,
            "warnings": self.warnings,
        })
    }

    fn forgotten(tunnel_id: &str) -> Self {
        Self {
            deleted_on_cloudflare: false,
            warnings: vec![format!(
                "tunnel {tunnel_id} was only forgotten locally; delete it on Cloudflare if coulson created it"
            )],
        }
    }
}

/// Delete a coulson-created tunnel on Cloudflare: its DNS record first, then
/// the tunnel. Each failure aborts with the local records intact.
async fn delete_created_tunnel(
    auth: &CfAuth,
    creds: &tunnel::TunnelCredentials,
    hostname: Option<&str>,
) -> Result<(), ServiceError> {
    let tunnel_id = &creds.tunnel_id;
    if let Some(hostname) = hostname {
        let zone = zone_for(auth, hostname)
            .await
            .map_err(|e| cf_step_failed("DNS zone lookup", tunnel_id, e))?;
        delete_tunnel_dns(auth, &zone, hostname, tunnel_id)
            .await
            .map_err(|e| cf_step_failed("DNS record deletion", tunnel_id, e))?;
    }
    // The tunnel lives in the account its credentials name.
    tunnel::named::delete_named_tunnel(&auth.token, &creds.account_tag, tunnel_id)
        .await
        .map_err(|e| cf_step_failed("tunnel deletion", tunnel_id, e.into()))
}

// ---------------------------------------------------------------------------
// Global tunnel
// ---------------------------------------------------------------------------

fn saved_global(state: &SharedState) -> Option<(tunnel::TunnelCredentials, String)> {
    let creds = setting(state, "named_tunnel.credentials")
        .and_then(|s| serde_json::from_str::<tunnel::TunnelCredentials>(&s).ok())?;
    let domain = setting(state, "named_tunnel.domain")?;
    Some((creds, domain))
}

fn disconnect_global(state: &SharedState) {
    if let Some(handle) = state.named_tunnel.lock().take() {
        handle.task.abort();
        state.tunnel_conns.write().clear();
        tracing::info!("named tunnel disconnected");
    }
}

/// Connect the saved global tunnel unless it already is.
pub async fn connect_saved_global(state: &SharedState) -> Result<String, ServiceError> {
    let (creds, domain) = saved_global(state).ok_or_else(|| {
        ServiceError::InvalidParams(
            "no global tunnel configured; run `coulson tunnel init`".to_string(),
        )
    })?;
    if state.named_tunnel.lock().is_some() {
        return Ok(domain);
    }
    let handle = tunnel::start_named_tunnel(
        creds,
        domain.clone(),
        state.domain_suffix.clone(),
        state.listen_http.port(),
        tunnel::proxy::AppConfigSource::new(state.store.clone(), state.apps_root.clone()),
        Some(state.share_signer.clone()),
        state.tunnel_conns.clone(),
    )
    .await
    .map_err(internal)?;
    *state.named_tunnel.lock() = Some(handle);
    Ok(domain)
}

#[derive(Debug)]
pub struct GlobalTunnel {
    pub tunnel_id: String,
    pub domain: String,
    pub already_configured: bool,
}

/// A global tunnel is already configured: fine for the same tunnel/domain
/// (make sure it is connected), an error for anything else.
async fn reuse_global(
    state: &SharedState,
    domain: &str,
    tunnel_id: Option<&str>,
) -> Result<Option<GlobalTunnel>, ServiceError> {
    let Some((creds, saved_domain)) = saved_global(state) else {
        return Ok(None);
    };
    if saved_domain != domain || tunnel_id.is_some_and(|id| id != creds.tunnel_id) {
        return Err(ServiceError::InvalidParams(format!(
            "a global tunnel is already configured for {saved_domain}; run `coulson tunnel destroy` first"
        )));
    }
    connect_saved_global(state).await?;
    Ok(Some(GlobalTunnel {
        tunnel_id: creds.tunnel_id,
        domain: saved_domain,
        already_configured: true,
    }))
}

fn save_global(
    state: &SharedState,
    creds: &tunnel::TunnelCredentials,
    domain: &str,
    origin: TunnelOrigin,
) -> Result<(), ServiceError> {
    for key in GLOBAL_KEYS {
        clear_setting(state, key);
    }
    let creds_json = serde_json::to_string(creds).map_err(internal)?;
    state
        .store
        .set_setting("named_tunnel.credentials", &creds_json)
        .map_err(internal)?;
    state
        .store
        .set_setting("named_tunnel.domain", domain)
        .map_err(internal)?;
    set_origin(state, GLOBAL_ORIGIN, origin, &creds.tunnel_id);
    Ok(())
}

/// Create the global tunnel, route `*.<domain>` to it and connect.
pub async fn global_create(
    state: &SharedState,
    domain: &str,
    tunnel_name: Option<&str>,
) -> Result<GlobalTunnel, ServiceError> {
    let _guard = lock_global(state).await;
    if let Some(existing) = reuse_global(state, domain, None).await? {
        return Ok(existing);
    }
    let auth = require_auth(state).await?;
    let wildcard = format!("*.{domain}");
    let zone = zone_for(&auth, &wildcard).await?;
    let name = tunnel_name
        .map(str::trim)
        .filter(|n| !n.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("coulson-{domain}"));

    let (creds, tunnel_id) =
        tunnel::named::create_named_tunnel(&auth.token, &auth.account_id, &name).await?;
    if let Err(e) = route_hostname(&auth, &zone, &tunnel_id, &wildcard).await {
        let _ = tunnel::named::delete_named_tunnel(&auth.token, &auth.account_id, &tunnel_id).await;
        return Err(e);
    }
    save_global(state, &creds, domain, TunnelOrigin::Created)?;
    connect_saved_global(state).await?;
    Ok(GlobalTunnel {
        tunnel_id,
        domain: domain.to_string(),
        already_configured: false,
    })
}

/// Use an existing tunnel (from a tunnel token) as the global tunnel. Its
/// routing stays the user's job in the Cloudflare dashboard.
pub async fn global_import(
    state: &SharedState,
    token: &str,
    domain: &str,
) -> Result<GlobalTunnel, ServiceError> {
    let creds = tunnel::decode_tunnel_token(token)
        .map_err(|e| ServiceError::InvalidParams(format!("invalid tunnel token: {e}")))?;
    let _guard = lock_global(state).await;
    if let Some(existing) = reuse_global(state, domain, Some(&creds.tunnel_id)).await? {
        return Ok(existing);
    }
    let tunnel_id = creds.tunnel_id.clone();
    save_global(state, &creds, domain, TunnelOrigin::Imported)?;
    connect_saved_global(state).await?;
    Ok(GlobalTunnel {
        tunnel_id,
        domain: domain.to_string(),
        already_configured: false,
    })
}

/// Destroy the global tunnel: delete it on Cloudflare if coulson created it,
/// otherwise just forget it.
pub async fn global_destroy(state: &SharedState) -> Result<Teardown, ServiceError> {
    let _guard = lock_global(state).await;
    let (creds, domain) = saved_global(state)
        .ok_or_else(|| ServiceError::InvalidParams("no global tunnel is configured".to_string()))?;
    let mut out = Teardown::default();
    if origin_of(state, GLOBAL_ORIGIN, &creds) == TunnelOrigin::Created {
        let auth = require_auth(state).await?;
        // Stop serving; settings stay until Cloudflare is cleaned up, so a
        // failure can be retried (the daemon would reconnect on restart).
        disconnect_global(state);
        delete_created_tunnel(&auth, &creds, Some(&format!("*.{domain}"))).await?;
        out.deleted_on_cloudflare = true;
    } else {
        disconnect_global(state);
        // Older versions let `connect --token` replace a created tunnel's
        // credentials but keep its wildcard record: not this tunnel's.
        if let Some(rid) = setting(state, "named_tunnel.dns_record_id") {
            out.warnings.push(format!(
                "DNS record {rid} (*.{domain}) from an earlier coulson tunnel was left on Cloudflare"
            ));
        }
    }
    for key in GLOBAL_KEYS {
        clear_setting(state, key);
    }
    Ok(out)
}

/// Forget the global tunnel without touching Cloudflare.
pub async fn global_forget(state: &SharedState) -> Result<Teardown, ServiceError> {
    let _guard = lock_global(state).await;
    let (creds, _) = saved_global(state)
        .ok_or_else(|| ServiceError::InvalidParams("no global tunnel is configured".to_string()))?;
    disconnect_global(state);
    for key in GLOBAL_KEYS {
        clear_setting(state, key);
    }
    Ok(Teardown::forgotten(&creds.tunnel_id))
}

// ---------------------------------------------------------------------------
// Per-app tunnels
// ---------------------------------------------------------------------------

/// The app's tunnel mode once its named tunnel is gone: only Named stops; a
/// Quick or Global tunnel the app switched to keeps running.
fn mode_without_named(app: &AppSpec) -> TunnelMode {
    match app.tunnel_mode {
        TunnelMode::Named => TunnelMode::None,
        other => other,
    }
}

fn app_named_parts(
    app: &AppSpec,
) -> Result<(String, Option<tunnel::TunnelCredentials>), ServiceError> {
    let tunnel_id = app
        .app_tunnel_id
        .clone()
        .ok_or_else(|| ServiceError::InvalidParams("app has no named tunnel".to_string()))?;
    let creds = app
        .app_tunnel_creds
        .as_deref()
        .and_then(|c| serde_json::from_str::<tunnel::TunnelCredentials>(c).ok());
    Ok((tunnel_id, creds))
}

fn forget_app_record(state: &SharedState, app: &AppSpec) -> Result<(), ServiceError> {
    let app_id = app.id.0;
    let _ = tunnel::stop_app_named_tunnel(&state.app_tunnels, app_id);
    state
        .store
        .set_app_tunnel_state(app_id, None, None, None, None, mode_without_named(app))
        .map_err(internal)?;
    clear_setting(state, &app_origin_key(app_id));
    let _ = state.reload_routes();
    Ok(())
}

/// Destroy an app's named tunnel: delete it on Cloudflare if coulson created
/// it, otherwise just forget it.
pub async fn app_destroy(state: &SharedState, app_id: i64) -> Result<Teardown, ServiceError> {
    let _guard = lock_app(state, app_id).await;
    let app = app_get_by_id(state, app_id)?;
    let (tunnel_id, creds) = app_named_parts(&app)?;
    let mut out = Teardown::default();

    let origin = match &creds {
        Some(c) if c.tunnel_id == tunnel_id => origin_of(state, &app_origin_key(app_id), c),
        _ => {
            return Err(ServiceError::InvalidParams(format!(
                "cannot tell whether coulson created tunnel {tunnel_id} (no saved credentials); \
                 use --local-only to forget it"
            )))
        }
    };
    if origin == TunnelOrigin::Created {
        let auth = require_auth(state).await?;
        let creds = creds.expect("checked above");
        // Stop serving but keep every field a retry needs.
        let _ = tunnel::stop_app_named_tunnel(&state.app_tunnels, app_id);
        state
            .store
            .set_app_tunnel_state(
                app_id,
                Some(&tunnel_id),
                app.app_tunnel_domain.as_deref(),
                app.app_tunnel_dns_id.as_deref(),
                app.app_tunnel_creds.as_deref(),
                mode_without_named(&app),
            )
            .map_err(internal)?;
        delete_created_tunnel(&auth, &creds, app.app_tunnel_domain.as_deref()).await?;
        out.deleted_on_cloudflare = true;
    }
    forget_app_record(state, &app)?;
    Ok(out)
}

/// Forget an app's named tunnel without touching Cloudflare.
pub async fn app_forget(state: &SharedState, app_id: i64) -> Result<Teardown, ServiceError> {
    let _guard = lock_app(state, app_id).await;
    let app = app_get_by_id(state, app_id)?;
    let (tunnel_id, _) = app_named_parts(&app)?;
    forget_app_record(state, &app)?;
    Ok(Teardown::forgotten(&tunnel_id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service;

    // These tests never reach Cloudflare or the keychain: every path they take
    // decides before needing access (imported tunnels, forget, validation).

    fn test_state() -> (SharedState, i64) {
        let dir = std::env::temp_dir().join(format!("coulson-cf-{}", uuid::Uuid::now_v7()));
        let cfg = crate::config::CoulsonConfig {
            apps_root: dir.join("apps"),
            sqlite_path: dir.join("db"),
            control_socket: dir.join("s"),
            scan_warnings_path: dir.join("warnings"),
            runtime_dir: dir.join("runtime"),
            certs_dir: dir.join("certs"),
            process_backend: crate::config::ProcessBackend::Direct,
            ..Default::default()
        };
        let state = crate::build_state(&cfg).unwrap();
        let (app, _) = state
            .store
            .upsert_scanned_managed(
                "demo",
                &crate::domain::DomainName("demo.coulson.local".into()),
                dir.to_str().unwrap(),
                "procfile",
                true,
                "fs",
                "entry",
                None,
            )
            .unwrap();
        (state, app.id.0)
    }

    fn creds_json(tunnel_id: &str, hostname: &str) -> String {
        json!({
            "tunnel_id": tunnel_id,
            "account_tag": "acct",
            "secret": "c2VjcmV0",
            "hostname": hostname,
        })
        .to_string()
    }

    fn token_for(tunnel_id: &str) -> String {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD
            .encode(json!({ "a": "acct", "t": tunnel_id, "s": "c2VjcmV0" }).to_string())
    }

    /// App holding an imported named tunnel, currently in `mode`.
    fn seed_imported_app_tunnel(state: &SharedState, app_id: i64, mode: TunnelMode) {
        state
            .store
            .set_app_tunnel_state(
                app_id,
                Some("tun-1"),
                Some("api.example.com"),
                None,
                Some(&creds_json("tun-1", "")),
                mode,
            )
            .unwrap();
    }

    #[test]
    fn origin_is_bound_to_key_and_tunnel() {
        let (state, app_id) = test_state();
        let key = app_origin_key(app_id);
        set_origin(&state, &key, TunnelOrigin::Created, "tun-1");
        assert_eq!(
            recorded_origin(&state, &key, "tun-1"),
            Some(TunnelOrigin::Created)
        );
        assert_eq!(recorded_origin(&state, &key, "tun-2"), None);
        assert_eq!(
            recorded_origin(&state, &app_origin_key(app_id + 1), "tun-1"),
            None
        );
    }

    #[test]
    fn legacy_origin_follows_how_credentials_were_made() {
        // Token-decoded credentials carry no hostname, API-created ones do;
        // destroy relies on this for tunnels from before origins existed.
        let imported = tunnel::decode_tunnel_token(&token_for("tun")).unwrap();
        assert_eq!(legacy_origin(&imported), TunnelOrigin::Imported);
        let created = tunnel::TunnelCredentials {
            hostname: "tun.cfargotunnel.com".into(),
            ..imported
        };
        assert_eq!(legacy_origin(&created), TunnelOrigin::Created);
    }

    #[test]
    fn route_error_explains_existing_record_and_hides_raw_json() {
        let conflict = json!({
            "errors": [{"code": 1003, "message": "Failed to create record *.example.com"}],
            "success": false,
        });
        let e = route_error("*.example.com", reqwest::StatusCode::CONFLICT, &conflict);
        let ServiceError::InvalidParams(msg) = e else {
            panic!("expected InvalidParams, got {e:?}");
        };
        assert!(msg.starts_with("*.example.com already has a DNS record"));

        let other = json!({"errors": [{"code": 10000, "message": "Authentication error"}]});
        let msg = route_error("a.example.com", reqwest::StatusCode::FORBIDDEN, &other).to_string();
        assert!(msg.ends_with(": Authentication error"), "{msg}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn zone_for_stays_inside_the_signed_in_zone() {
        let auth = CfAuth {
            token: "t".into(),
            account_id: "a".into(),
            zone: Some(SignedInZone {
                id: "z".into(),
                name: "example.com".into(),
            }),
        };
        for ok in [
            "example.com",
            "api.example.com",
            "*.example.com",
            "*.dev.example.com",
        ] {
            assert_eq!(zone_for(&auth, ok).await.unwrap(), "z", "{ok}");
        }
        for bad in ["example.org", "badexample.com", "*.other.net"] {
            assert!(zone_for(&auth, bad).await.is_err(), "{bad}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn destroying_imported_app_tunnel_only_forgets_and_keeps_quick_mode() {
        let (state, app_id) = test_state();
        // The app has since switched to a quick tunnel.
        seed_imported_app_tunnel(&state, app_id, TunnelMode::Quick);
        let out = app_destroy(&state, app_id).await.unwrap();
        assert!(!out.deleted_on_cloudflare);
        let app = app_get_by_id(&state, app_id).unwrap();
        assert!(app.app_tunnel_id.is_none());
        assert_eq!(app.tunnel_mode, TunnelMode::Quick);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn forget_never_needs_cloudflare() {
        let (state, app_id) = test_state();
        state
            .store
            .set_app_tunnel_state(
                app_id,
                Some("tun-1"),
                Some("api.example.com"),
                None,
                Some(&creds_json("tun-1", "tun-1.cfargotunnel.com")),
                TunnelMode::Named,
            )
            .unwrap();
        set_origin(
            &state,
            &app_origin_key(app_id),
            TunnelOrigin::Created,
            "tun-1",
        );
        let out = app_forget(&state, app_id).await.unwrap();
        assert!(!out.deleted_on_cloudflare);
        assert_eq!(out.warnings.len(), 1);
        let app = app_get_by_id(&state, app_id).unwrap();
        assert!(app.app_tunnel_id.is_none());
        assert_eq!(app.tunnel_mode, TunnelMode::None);
        assert!(recorded_origin(&state, &app_origin_key(app_id), "tun-1").is_none());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn tunnel_changes_of_one_app_are_serialized() {
        let (state, app_id) = test_state();
        seed_imported_app_tunnel(&state, app_id, TunnelMode::Named);
        let guard = lock_app(&state, app_id).await;
        let task = tokio::spawn({
            let state = state.clone();
            async move { app_forget(&state, app_id).await }
        });
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(!task.is_finished(), "forget must wait for the app's lock");
        drop(guard);
        task.await.unwrap().unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn named_start_rejects_bad_token_and_tunnel_switches() {
        let (state, app_id) = test_state();
        let err = service::app_set_tunnel_mode(
            &state,
            app_id,
            TunnelMode::Named,
            Some("api.example.com"),
            Some("not-a-token"),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("invalid tunnel token"), "{err}");

        seed_imported_app_tunnel(&state, app_id, TunnelMode::None);
        for (domain, token) in [
            ("other.example.com", None),
            ("api.example.com", Some(token_for("tun-2"))),
        ] {
            let err = service::app_set_tunnel_mode(
                &state,
                app_id,
                TunnelMode::Named,
                Some(domain),
                token.as_deref(),
            )
            .await
            .unwrap_err();
            assert!(err.to_string().contains("destroy"), "{err}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn global_import_and_destroy_of_imported_tunnel() {
        let (state, _) = test_state();
        // Configured as imported, e.g. by an older `connect --token`, with a
        // leftover DNS record from an earlier created tunnel.
        state
            .store
            .set_setting("named_tunnel.credentials", &creds_json("tun-g", ""))
            .unwrap();
        state
            .store
            .set_setting("named_tunnel.domain", "example.com")
            .unwrap();
        state
            .store
            .set_setting("named_tunnel.dns_record_id", "rec-old")
            .unwrap();

        // Importing a different tunnel is refused.
        let err = global_import(&state, &token_for("tun-other"), "example.com")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("destroy"), "{err}");

        let out = global_destroy(&state).await.unwrap();
        assert!(!out.deleted_on_cloudflare);
        assert!(out.warnings.iter().any(|w| w.contains("rec-old")));
        assert!(saved_global(&state).is_none());
        assert!(setting(&state, "named_tunnel.dns_record_id").is_none());
    }
}
