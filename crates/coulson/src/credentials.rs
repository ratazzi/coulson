use keyring::Entry;

const SERVICE: &str = "coulson";
const CF_TOKEN_ACCOUNT: &str = "cf-api-token";

pub fn store_api_token(token: &str) -> anyhow::Result<()> {
    let entry = Entry::new(SERVICE, CF_TOKEN_ACCOUNT)?;
    entry.set_password(token)?;
    Ok(())
}

pub fn get_api_token() -> anyhow::Result<Option<String>> {
    let entry = Entry::new(SERVICE, CF_TOKEN_ACCOUNT)?;
    match entry.get_password() {
        Ok(token) => Ok(Some(token)),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

pub fn delete_api_token() -> anyhow::Result<()> {
    let entry = Entry::new(SERVICE, CF_TOKEN_ACCOUNT)?;
    match entry.delete_credential() {
        Ok(()) => Ok(()),
        Err(keyring::Error::NoEntry) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// Origin cert from "Sign in to Cloudflare" (PEM with a zone-scoped API token).
const CF_ORIGIN_CERT_ACCOUNT: &str = "cf-origin-cert";

pub fn store_origin_cert(pem: &str) -> anyhow::Result<()> {
    Entry::new(SERVICE, CF_ORIGIN_CERT_ACCOUNT)?.set_password(pem)?;
    Ok(())
}

pub fn get_origin_cert() -> anyhow::Result<Option<String>> {
    match Entry::new(SERVICE, CF_ORIGIN_CERT_ACCOUNT)?.get_password() {
        Ok(pem) => Ok(Some(pem)),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

pub fn delete_origin_cert() -> anyhow::Result<()> {
    match Entry::new(SERVICE, CF_ORIGIN_CERT_ACCOUNT)?.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(e) => Err(e.into()),
    }
}
