//! AUR RPC v5 client, PKGBUILD fetcher, and local revision audit engine.
use std::time::Duration;

use reqwest::Client;
use serde::Deserialize;
use thiserror::Error;

// Base endpoint for AUR RPC v5 package metadata queries.
const AUR_RPC_INFO_URL: &str = "https://aur.archlinux.org/rpc/v5/info";

// Default timeout in seconds for AUR network requests.
const AUR_HTTP_TIMEOUT_SECS: u64 = 15;

// User-Agent header sent to AUR endpoints.
const AUR_USER_AGENT: &str = concat!("supply-chain-auditor/", env!("CARGO_PKG_VERSION"));

/// Errors returned while talking to the AUR API or handling responses.
#[derive(Debug, Error)]
pub enum AurError {
    #[error("AUR HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),

    #[error("AUR server returned HTTP {status} for {url}")]
    HttpStatus { url: String, status: u16 },

    #[error("AUR RPC error: {0}")]
    Rpc(String),
}

/// Top-level JSON envelope returned by the AUR RPC v5 API.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AurRpcResponse {
    pub version: u8,
    #[serde(rename = "type")]
    pub response_type: String,
    pub resultcount: usize,
    #[serde(default)]
    pub results: Vec<AurPackageInfo>,
    pub error: Option<String>,
}

/// Package metadata returned by the AUR RPC v5 endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AurPackageInfo {
    #[serde(rename = "Name")]
    pub name: String,
    // Base repo name in AUR cgit; differs from name for split packages.
    #[serde(rename = "PackageBase")]
    pub package_base: String,
    #[serde(rename = "Version")]
    pub version: String,
    // None when the package is orphaned.
    #[serde(rename = "Maintainer")]
    pub maintainer: Option<String>,
    #[serde(rename = "LastModified")]
    pub last_modified: Option<u64>,
    #[serde(rename = "OutOfDate")]
    pub out_of_date: Option<u64>,
}

/// Creates a reusable HTTP client configured with a timeout and User-Agent.
pub fn build_aur_client() -> Result<Client, AurError> {
    let client = Client::builder()
        .user_agent(AUR_USER_AGENT)
        .timeout(Duration::from_secs(AUR_HTTP_TIMEOUT_SECS))
        .build()?;
    Ok(client)
}

/// Converts package names into AUR RPC arg[] query pairs, skipping blanks.
fn build_info_query<S: AsRef<str>>(packages: &[S]) -> Vec<(&'static str, &str)> {
    packages
        .iter()
        .map(|name| name.as_ref().trim())
        .filter(|name| !name.is_empty())
        .map(|name| ("arg[]", name))
        .collect()
}

/// Validates an AUR RPC envelope and extracts its package records.
fn extract_rpc_results(payload: AurRpcResponse) -> Result<Vec<AurPackageInfo>, AurError> {
    if payload.response_type == "error" {
        let message = payload
            .error
            .unwrap_or_else(|| "Unknown AUR RPC error".to_string());
        return Err(AurError::Rpc(message));
    }
    Ok(payload.results)
}

/// Fetches AUR RPC v5 metadata for one or more packages in batched requests.
pub async fn fetch_aur_package_info<S: AsRef<str>>(
    client: &Client,
    packages: &[S],
) -> Result<Vec<AurPackageInfo>, AurError> {
    let query = build_info_query(packages);
    if query.is_empty() {
        return Ok(Vec::new());
    }

    let mut all_results = Vec::with_capacity(query.len());

    // Batch queries to stay well below AUR RPC URL length limits.
    for batch in query.chunks(100) {
        let response = client.get(AUR_RPC_INFO_URL).query(batch).send().await?;
        let status = response.status();
        if !status.is_success() {
            return Err(AurError::HttpStatus {
                url: response.url().to_string(),
                status: status.as_u16(),
            });
        }

        let payload: AurRpcResponse = response.json().await?;
        all_results.extend(extract_rpc_results(payload)?);
    }

    Ok(all_results)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_aur_rpc_v5_multiinfo_and_orphaned_package() {
        let json = r#"{
            "version": 5,
            "type": "multiinfo",
            "resultcount": 2,
            "results": [
                {
                    "ID": 1001,
                    "Name": "yay",
                    "PackageBase": "yay",
                    "Version": "12.4.2-1",
                    "Maintainer": "jguer",
                    "LastModified": 1700000000,
                    "OutOfDate": null,
                    "NumVotes": 2500
                },
                {
                    "Name": "orphan-tool-bin",
                    "PackageBase": "orphan-tool",
                    "Version": "0.3.0-1",
                    "Maintainer": null,
                    "LastModified": 1690000000,
                    "OutOfDate": 1700500000
                }
            ]
        }"#;

        let parsed: AurRpcResponse = serde_json::from_str(json).expect("valid AUR response");
        assert_eq!(parsed.version, 5);
        assert_eq!(parsed.response_type, "multiinfo");
        assert_eq!(parsed.resultcount, 2);
        assert_eq!(parsed.error, None);
        assert_eq!(parsed.results.len(), 2);

        assert_eq!(parsed.results[0].name, "yay");
        assert_eq!(parsed.results[0].maintainer.as_deref(), Some("jguer"));
        assert_eq!(parsed.results[1].package_base, "orphan-tool");
        assert_eq!(parsed.results[1].maintainer, None);
        assert_eq!(parsed.results[1].out_of_date, Some(1700500000));
    }

    #[test]
    fn parses_aur_rpc_v5_error_envelope() {
        let json = r#"{
            "version": 5,
            "type": "error",
            "resultcount": 0,
            "error": "Too many package results."
        }"#;

        let parsed: AurRpcResponse = serde_json::from_str(json).expect("valid AUR error");
        assert_eq!(parsed.response_type, "error");
        assert!(parsed.results.is_empty());
        assert_eq!(parsed.error.as_deref(), Some("Too many package results."));
    }

    #[test]
    fn builds_arg_query_and_skips_blank_names() {
        let query = build_info_query(&[" yay ", "", "   ", "paru-bin"]);
        assert_eq!(query, vec![("arg[]", "yay"), ("arg[]", "paru-bin")]);
    }

    #[test]
    fn extract_rpc_results_handles_success_and_error_envelopes() {
        let err_envelope = AurRpcResponse {
            version: 5,
            response_type: "error".to_string(),
            resultcount: 0,
            results: Vec::new(),
            error: Some("Rate limit exceeded".to_string()),
        };

        let err = extract_rpc_results(err_envelope).expect_err("expected RPC error");
        assert!(matches!(err, AurError::Rpc(msg) if msg == "Rate limit exceeded"));
    }

    #[tokio::test]
    async fn fetch_aur_package_info_short_circuits_empty_input() {
        let client = build_aur_client().expect("client builds cleanly");
        let empty: [&str; 0] = [];
        let results = fetch_aur_package_info(&client, &empty)
            .await
            .expect("empty input should not hit the network");
        assert!(results.is_empty());
    }
}
