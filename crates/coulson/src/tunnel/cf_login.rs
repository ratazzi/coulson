//! "Sign in to Cloudflare" through the same browser flow as `cloudflared
//! tunnel login`: the user signs in on dash.cloudflare.com and picks a zone,
//! and Cloudflare hands back an origin cert holding an API token scoped to
//! that zone (tunnel management + DNS routing for it).
//!
//! Flow (cloudflared `token/transfer.go`, unencrypted variant used by login):
//! 1. open `https://dash.cloudflare.com/argotunnel?aud=&callback=<store>/<id>`
//! 2. long-poll `GET <store>/<id>` until it answers 200 with the cert PEM.

use anyhow::{bail, Context};
use base64::Engine;
use serde::Deserialize;

const LOGIN_URL: &str = "https://dash.cloudflare.com/argotunnel";
const STORE_URL: &str = "https://login.cloudflareaccess.org/";
const CF_API_BASE: &str = "https://api.cloudflare.com/client/v4";
const POLL_ATTEMPTS: usize = 10;

/// Contents of the `ARGO TUNNEL TOKEN` block of an origin cert.
#[derive(Debug, Clone, Deserialize, serde::Serialize)]
pub struct OriginCert {
    #[serde(rename = "zoneID")]
    pub zone_id: String,
    #[serde(rename = "accountID")]
    pub account_id: String,
    #[serde(rename = "apiToken")]
    pub api_token: String,
}

/// A fresh login request: the URL to open and where to collect the cert.
pub struct LoginRequest {
    pub browser_url: String,
    poll_url: String,
}

pub fn login_request() -> LoginRequest {
    // cloudflared uses a NaCl public key here; for the unencrypted login
    // transfer it only serves as an unguessable rendezvous id.
    let id: [u8; 32] = rand::random();
    let id = base64::engine::general_purpose::URL_SAFE.encode(id);
    let poll_url = format!("{STORE_URL}{id}");
    let mut url = reqwest::Url::parse(LOGIN_URL).expect("static url");
    url.query_pairs_mut()
        .append_pair("aud", "")
        .append_pair("callback", &poll_url);
    LoginRequest {
        browser_url: url.to_string(),
        poll_url,
    }
}

/// Wait for the user to finish signing in and return the cert PEM.
pub async fn wait_for_cert(req: &LoginRequest) -> anyhow::Result<String> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(60))
        .user_agent(concat!("coulson/", env!("CARGO_PKG_VERSION")))
        .build()?;
    for _ in 0..POLL_ATTEMPTS {
        let resp = match client.get(&req.poll_url).send().await {
            Ok(r) => r,
            // A long poll that times out just means "not yet".
            Err(e) if e.is_timeout() => continue,
            Err(e) => return Err(e).context("failed to poll Cloudflare login"),
        };
        let status = resp.status();
        if status.is_server_error() {
            bail!(
                "Cloudflare login service error {status}: {}",
                resp.text().await.unwrap_or_default()
            );
        }
        if status == reqwest::StatusCode::OK {
            let body = resp.text().await?;
            if !body.is_empty() {
                return Ok(body);
            }
        }
    }
    bail!("timed out waiting for Cloudflare sign-in")
}

/// Parse the `ARGO TUNNEL TOKEN` block out of an origin cert PEM. Legacy
/// certs may also carry PRIVATE KEY / CERTIFICATE blocks, which are ignored.
pub fn decode_origin_cert(pem: &str) -> anyhow::Result<OriginCert> {
    const BEGIN: &str = "-----BEGIN ARGO TUNNEL TOKEN-----";
    const END: &str = "-----END ARGO TUNNEL TOKEN-----";
    let start = pem
        .find(BEGIN)
        .context("origin cert has no ARGO TUNNEL TOKEN block")?
        + BEGIN.len();
    let end = pem[start..].find(END).context("unterminated token block")? + start;
    let b64: String = pem[start..end]
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let json = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .context("token block is not base64")?;
    let cert: OriginCert = serde_json::from_slice(&json).context("token block is not JSON")?;
    if cert.zone_id.is_empty() || cert.account_id.is_empty() || cert.api_token.is_empty() {
        bail!("origin cert is missing zone, account or token");
    }
    Ok(cert)
}

/// Raw Cloudflare API call; returns (HTTP status, parsed JSON body).
pub async fn cf_call(
    api_token: &str,
    method: reqwest::Method,
    path: &str,
    body: Option<serde_json::Value>,
) -> anyhow::Result<(reqwest::StatusCode, serde_json::Value)> {
    let mut req = reqwest::Client::new()
        .request(method, format!("{CF_API_BASE}{path}"))
        .header("Authorization", format!("Bearer {api_token}"))
        .header("Accept", "application/json;version=1");
    if let Some(b) = body {
        req = req.json(&b);
    }
    let resp = req
        .send()
        .await
        .context("failed to contact Cloudflare API")?;
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    let json = serde_json::from_str(&text).unwrap_or(serde_json::Value::String(text));
    Ok((status, json))
}

/// Point `hostname` at the tunnel the way `cloudflared tunnel route dns`
/// does: Cloudflare creates the proxied CNAME itself.
pub async fn route_dns(
    api_token: &str,
    zone_id: &str,
    tunnel_id: &str,
    hostname: &str,
) -> anyhow::Result<(reqwest::StatusCode, serde_json::Value)> {
    cf_call(
        api_token,
        reqwest::Method::PUT,
        &format!("/zones/{zone_id}/tunnels/{tunnel_id}/routes"),
        Some(serde_json::json!({
            "type": "dns",
            "user_hostname": hostname,
            "overwrite_existing": false,
        })),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_token_block_and_ignores_legacy_blocks() {
        let json = r#"{"zoneID":"z1","accountID":"a1","apiToken":"t1"}"#;
        let b64 = base64::engine::general_purpose::STANDARD.encode(json);
        let (a, b) = b64.split_at(b64.len() / 2);
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n\
             -----BEGIN ARGO TUNNEL TOKEN-----\n{a}\n{b}\n-----END ARGO TUNNEL TOKEN-----\n"
        );
        let cert = decode_origin_cert(&pem).unwrap();
        assert_eq!(
            (
                cert.zone_id.as_str(),
                cert.account_id.as_str(),
                cert.api_token.as_str()
            ),
            ("z1", "a1", "t1")
        );
        assert!(decode_origin_cert("-----BEGIN CERTIFICATE-----").is_err());
    }

    #[test]
    fn login_url_carries_the_poll_callback() {
        let req = login_request();
        let url = reqwest::Url::parse(&req.browser_url).unwrap();
        let callback = url
            .query_pairs()
            .find(|(k, _)| k == "callback")
            .map(|(_, v)| v.into_owned())
            .unwrap();
        assert_eq!(callback, req.poll_url);
        assert!(callback.starts_with(STORE_URL));
    }
}
