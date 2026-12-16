// Written by Paul Clevett
// (C)Copyright IntelligentWolf Ltd
// https://wolf.uk.com

//! Configurator — structured configuration management for Wolf suite components
//!
//! Provides form-based configuration UIs for:
//! - WolfProxy (nginx site management)
//! - WolfServe (Apache2 vhost and module management)
//! - WolfDisk / WolfScale (TOML config editing)

pub mod exec_target;
pub mod nginx;
pub mod apache;
pub mod toml_editor;

pub use exec_target::ExecTarget;

use serde::{Deserialize, Serialize};

/// A site/vhost configuration entry
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SiteEntry {
    pub name: String,
    pub enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config_content: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub server_names: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub targets_summary: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lb_method: Option<String>,
    #[serde(default)]
    pub ssl: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub listen_ports: Vec<u16>,
    /// True on Debian when `/etc/nginx/sites-enabled/<name>` is a regular file
    /// rather than a symlink to `sites-available/<name>`.
    #[serde(default)]
    pub standalone_enabled_file: bool,
    /// Number of `server {` blocks detected in the file (>1 means multi-vhost file).
    #[serde(default)]
    pub server_block_count: usize,
}

/// Result of a configuration test (nginx -t / apachectl configtest)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigTestResult {
    pub success: bool,
    pub output: String,
}

/// Validate a site/config file name to prevent path traversal
pub fn validate_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("Name cannot be empty".to_string());
    }
    if name.contains("..") || name.contains('/') || name.contains('\\') {
        return Err("Name contains invalid characters".to_string());
    }
    if !name.chars().all(|c| c.is_alphanumeric() || c == '.' || c == '_' || c == '-') {
        return Err("Name may only contain letters, numbers, dots, hyphens, and underscores".to_string());
    }
    Ok(())
}
