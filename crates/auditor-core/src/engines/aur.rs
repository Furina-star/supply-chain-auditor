//! AUR RPC v5 client, PKGBUILD fetcher, and local revision audit engine.

use serde::Deserialize;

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
}
