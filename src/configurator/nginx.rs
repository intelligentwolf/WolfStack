// Written by Paul Clevett
// (C)Copyright IntelligentWolf Ltd
// https://wolf.uk.com

//! Nginx site management for WolfProxy configurator

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use crate::installer::DistroFamily;
use super::{SiteEntry, ConfigTestResult, validate_name, ExecTarget};

/// Distro-specific nginx paths
struct NginxPaths {
    sites_available: &'static str,
    sites_enabled: Option<&'static str>,
    is_debian: bool,
}

fn nginx_paths(target: &ExecTarget) -> NginxPaths {
    // Check if Debian-style sites-available exists
    let has_sites_available = target.path_exists("/etc/nginx/sites-available").unwrap_or(false);
    if has_sites_available {
        return NginxPaths {
            sites_available: "/etc/nginx/sites-available",
            sites_enabled: Some("/etc/nginx/sites-enabled"),
            is_debian: true,
        };
    }

    // Check distro as secondary signal
    match target.detect_distro() {
        DistroFamily::Debian => NginxPaths {
            sites_available: "/etc/nginx/sites-available",
            sites_enabled: Some("/etc/nginx/sites-enabled"),
            is_debian: true,
        },
        _ => NginxPaths {
            sites_available: "/etc/nginx/conf.d",
            sites_enabled: None,
            is_debian: false,
        },
    }
}

fn default_listen_port() -> u16 { 80 }
fn default_upstream_port() -> u16 { 3000 }
fn default_weight() -> u32 { 1 }
fn default_max_fails() -> u32 { 3 }
fn default_fail_timeout() -> u32 { 30 }
fn default_backend_scheme() -> String { "http".to_string() }
fn default_lb_method() -> String { "round_robin".to_string() }
fn default_true() -> bool { true }
fn default_keepalive() -> u32 { 32 }

/// Single upstream backend target for load-balanced reverse proxy sites.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NginxUpstreamTarget {
    pub address: String,
    #[serde(default = "default_upstream_port")]
    pub port: u16,
    #[serde(default = "default_weight")]
    pub weight: u32,
    #[serde(default = "default_max_fails")]
    pub max_fails: u32,
    #[serde(default = "default_fail_timeout")]
    pub fail_timeout_secs: u32,
    #[serde(default)]
    pub backup: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// Parameters for generating an nginx / WolfProxy site config
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NginxSiteParams {
    pub server_name: String,
    #[serde(default = "default_listen_port")]
    pub listen_port: u16,
    #[serde(default)]
    pub ssl: bool,
    pub ssl_cert: Option<String>,
    pub ssl_key: Option<String>,
    pub proxy_pass: Option<String>,
    pub root: Option<String>,
    #[serde(default)]
    pub upstreams: Vec<NginxUpstreamTarget>,
    #[serde(default = "default_backend_scheme")]
    pub backend_scheme: String,
    #[serde(default = "default_lb_method")]
    pub lb_method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sticky_cookie_name: Option<String>,
    #[serde(default = "default_true")]
    pub websocket: bool,
    #[serde(default = "default_keepalive")]
    pub keepalive: u32,
}

impl Default for NginxSiteParams {
    fn default() -> Self {
        Self {
            server_name: String::new(),
            listen_port: default_listen_port(),
            ssl: false,
            ssl_cert: None,
            ssl_key: None,
            proxy_pass: None,
            root: None,
            upstreams: Vec::new(),
            backend_scheme: default_backend_scheme(),
            lb_method: default_lb_method(),
            sticky_cookie_name: None,
            websocket: true,
            keepalive: default_keepalive(),
        }
    }
}

/// Rich response returned by `read_site_detailed` for visual re-editing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NginxSiteReadResult {
    pub content: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub params: Option<NginxSiteParams>,
    pub is_multi_vhost: bool,
    pub standalone_enabled_file: bool,
    pub server_block_count: usize,
}

/// Result of atomic save + optional enable + config-test + optional reload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApplySiteResult {
    pub message: String,
    pub test_output: String,
    pub reloaded: bool,
}

/// On Debian, return `/etc/nginx/sites-enabled/<name>` if it exists as a regular
/// file (NOT a symlink). Editing `sites-available/<name>` has no effect on
/// nginx/wolfproxy when `sites-enabled/<name>` is a standalone file.
fn standalone_enabled_path(target: &ExecTarget, paths: &NginxPaths, name: &str) -> Option<String> {
    if !paths.is_debian {
        return None;
    }
    let enabled_dir = paths.sites_enabled?;
    let enabled_path = format!("{}/{}", enabled_dir, name);
    if target.path_exists(&enabled_path).unwrap_or(false)
        && !target.is_symlink(&enabled_path).unwrap_or(false)
    {
        Some(enabled_path)
    } else {
        None
    }
}

/// List all sites with enabled status and summary metadata
pub fn list_sites(target: &ExecTarget) -> Result<Vec<SiteEntry>, String> {
    let paths = nginx_paths(target);

    if !target.path_exists(paths.sites_available).unwrap_or(false) {
        // Sites dir doesn't exist yet — create it and return empty
        let _ = target.exec(&format!("mkdir -p '{}'", paths.sites_available));
        if let Some(enabled) = paths.sites_enabled {
            let _ = target.exec(&format!("mkdir -p '{}'", enabled));
        }
        return Ok(Vec::new());
    }

    let avail_names = target.list_dir(paths.sites_available)?;
    let mut name_set: BTreeSet<String> = BTreeSet::new();
    let mut disabled_set: BTreeSet<String> = BTreeSet::new();

    for raw in avail_names {
        if raw.starts_with('.') {
            continue;
        }
        if !paths.is_debian && raw.ends_with(".disabled") {
            let base = raw.trim_end_matches(".disabled").to_string();
            disabled_set.insert(base);
        } else {
            name_set.insert(raw);
        }
    }
    for base in &disabled_set {
        name_set.insert(base.clone());
    }

    if paths.is_debian
        && let Some(enabled_dir) = paths.sites_enabled
            && let Ok(enabled_names) = target.list_dir(enabled_dir) {
                for raw in enabled_names {
                    if !raw.starts_with('.') {
                        name_set.insert(raw);
                    }
                }
            }

    let mut sites = Vec::new();
    for name in name_set {
        let mut standalone_file = false;
        let enabled = if paths.is_debian {
            if let Some(enabled_dir) = paths.sites_enabled {
                let enabled_path = format!("{}/{}", enabled_dir, name);
                let exists = target.path_exists(&enabled_path).unwrap_or(false);
                let is_link = target.is_symlink(&enabled_path).unwrap_or(false);
                if exists && !is_link {
                    standalone_file = true;
                }
                exists || is_link
            } else {
                false
            }
        } else {
            !disabled_set.contains(&name) && name.ends_with(".conf")
        };

        let active_path = if standalone_file {
            format!("{}/{}", paths.sites_enabled.unwrap_or("/etc/nginx/sites-enabled"), name)
        } else if !paths.is_debian && !enabled {
            let dis_path = format!("{}/{}.disabled", paths.sites_available, name);
            if target.path_exists(&dis_path).unwrap_or(false) {
                dis_path
            } else {
                format!("{}/{}", paths.sites_available, name)
            }
        } else {
            format!("{}/{}", paths.sites_available, name)
        };

        let content = target.read_file(&active_path).unwrap_or_default();
        let summary = summarize_site_config(&content);

        sites.push(SiteEntry {
            name,
            enabled,
            config_content: None,
            server_names: summary.server_names,
            targets_summary: summary.targets_summary,
            lb_method: summary.lb_method,
            ssl: summary.ssl,
            listen_ports: summary.listen_ports,
            standalone_enabled_file: standalone_file,
            server_block_count: summary.server_block_count,
        });
    }
    sites.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(sites)
}

/// Read a single site config along with parsed visual-editor parameters.
pub fn read_site_detailed(target: &ExecTarget, name: &str) -> Result<NginxSiteReadResult, String> {
    validate_name(name)?;
    let paths = nginx_paths(target);

    if let Some(enabled_path) = standalone_enabled_path(target, &paths, name) {
        let content = target.read_file(&enabled_path)?;
        let (params, is_multi_vhost, server_block_count) = parse_site_for_editor(&content);
        return Ok(NginxSiteReadResult {
            content,
            params,
            is_multi_vhost,
            standalone_enabled_file: true,
            server_block_count,
        });
    }

    let avail_path = format!("{}/{}", paths.sites_available, name);
    let content = if target.path_exists(&avail_path).unwrap_or(false) {
        target.read_file(&avail_path)?
    } else {
        let disabled_path = format!("{}/{}.disabled", paths.sites_available, name);
        if target.path_exists(&disabled_path).unwrap_or(false) {
            target.read_file(&disabled_path)?
        } else {
            return Err(format!("Site {} not found", name));
        }
    };

    let (params, is_multi_vhost, server_block_count) = parse_site_for_editor(&content);
    Ok(NginxSiteReadResult {
        content,
        params,
        is_multi_vhost,
        standalone_enabled_file: false,
        server_block_count,
    })
}

/// Create or update a site config file (respects standalone regular files in sites-enabled)
pub fn save_site(target: &ExecTarget, name: &str, content: &str) -> Result<String, String> {
    validate_name(name)?;
    let paths = nginx_paths(target);
    if let Some(enabled_path) = standalone_enabled_path(target, &paths, name) {
        target.write_file(&enabled_path, content)?;
        return Ok(format!("Site {} saved (updated standalone sites-enabled file)", name));
    }
    let path = format!("{}/{}", paths.sites_available, name);
    target.write_file(&path, content)?;
    Ok(format!("Site {} saved", name))
}

/// Delete a site config (removes from both available and enabled)
pub fn delete_site(target: &ExecTarget, name: &str) -> Result<String, String> {
    validate_name(name)?;
    let paths = nginx_paths(target);

    // Remove from enabled first (Debian)
    if let Some(enabled_dir) = paths.sites_enabled {
        let enabled_path = format!("{}/{}", enabled_dir, name);
        if target.path_exists(&enabled_path).unwrap_or(false)
            || target.is_symlink(&enabled_path).unwrap_or(false)
        {
            let _ = target.remove_file(&enabled_path);
        }
    }

    // Remove from available/conf.d
    let avail_path = format!("{}/{}", paths.sites_available, name);
    let disabled_path = format!("{}.disabled", avail_path);
    let _ = target.remove_file(&avail_path);
    let _ = target.remove_file(&disabled_path);
    Ok(format!("Site {} deleted", name))
}

/// Enable a site
pub fn enable_site(target: &ExecTarget, name: &str) -> Result<String, String> {
    validate_name(name)?;
    let paths = nginx_paths(target);

    if paths.is_debian {
        if standalone_enabled_path(target, &paths, name).is_some() {
            return Ok(format!("Site {} is already enabled (standalone sites-enabled file)", name));
        }
        let avail = format!("{}/{}", paths.sites_available, name);
        let enabled_dir = paths.sites_enabled.unwrap_or("/etc/nginx/sites-enabled");
        let enabled = format!("{}/{}", enabled_dir, name);

        if !target.path_exists(&avail).unwrap_or(false) {
            return Err(format!("Site {} not found in sites-available", name));
        }
        target.symlink(&avail, &enabled)?;
        Ok(format!("Site {} enabled", name))
    } else {
        // conf.d: rename .conf.disabled -> .conf
        let disabled = format!("{}/{}.disabled", paths.sites_available, name);
        let enabled = format!("{}/{}", paths.sites_available, name);
        if target.path_exists(&disabled).unwrap_or(false) {
            target.exec(&format!("mv '{}' '{}'",
                disabled.replace('\'', "'\\''"),
                enabled.replace('\'', "'\\''")))?;
            Ok(format!("Site {} enabled", name))
        } else {
            Ok(format!("Site {} is already enabled", name))
        }
    }
}

/// Disable a site
pub fn disable_site(target: &ExecTarget, name: &str) -> Result<String, String> {
    validate_name(name)?;
    let paths = nginx_paths(target);

    if paths.is_debian {
        let enabled_dir = paths.sites_enabled.unwrap_or("/etc/nginx/sites-enabled");
        let enabled = format!("{}/{}", enabled_dir, name);
        if standalone_enabled_path(target, &paths, name).is_some() {
            // Preserve standalone sites-enabled file in sites-available before removing
            // so re-enabling later doesn't lose active changes or switch to a stale copy.
            let avail = format!("{}/{}", paths.sites_available, name);
            if let Ok(active_content) = target.read_file(&enabled) {
                if let Ok(old_avail) = target.read_file(&avail)
                    && old_avail != active_content
                {
                    let backup = format!("{}/.{}.pre-disable.bak", paths.sites_available, name);
                    let _ = target.write_file(&backup, &old_avail);
                }
                target.write_file(&avail, &active_content)?;
            }
        }
        target.remove_file(&enabled)?;
        Ok(format!("Site {} disabled", name))
    } else {
        // conf.d: rename .conf -> .conf.disabled
        let enabled = format!("{}/{}", paths.sites_available, name);
        let disabled = format!("{}.disabled", enabled);
        if target.path_exists(&enabled).unwrap_or(false) {
            target.exec(&format!("mv '{}' '{}'",
                enabled.replace('\'', "'\\''"),
                disabled.replace('\'', "'\\''")))?;
            Ok(format!("Site {} disabled", name))
        } else {
            Ok(format!("Site {} is already disabled", name))
        }
    }
}

/// Atomically save a site config, optionally enable it, run `test_config`,
/// roll back cleanly if `test_config` fails, and optionally reload the proxy.
pub fn apply_site(
    target: &ExecTarget,
    name: &str,
    content: &str,
    enable: bool,
    do_reload: bool,
) -> Result<ApplySiteResult, String> {
    validate_name(name)?;
    let paths = nginx_paths(target);

    // Capture rollback snapshot before modifying anything.
    let standalone_path = standalone_enabled_path(target, &paths, name);
    let avail_path = format!("{}/{}", paths.sites_available, name);
    let disabled_path = format!("{}/{}.disabled", paths.sites_available, name);
    let enabled_link_path = paths.sites_enabled.map(|d| format!("{}/{}", d, name));

    let prev_standalone = standalone_path.as_ref().and_then(|p| target.read_file(p).ok());
    let prev_avail_existed = target.path_exists(&avail_path).unwrap_or(false);
    let prev_avail = if prev_avail_existed { target.read_file(&avail_path).ok() } else { None };
    let prev_disabled_existed = !paths.is_debian && target.path_exists(&disabled_path).unwrap_or(false);
    let prev_disabled = if prev_disabled_existed { target.read_file(&disabled_path).ok() } else { None };
    let prev_link_existed = enabled_link_path.as_ref()
        .is_some_and(|p| target.path_exists(p).unwrap_or(false) || target.is_symlink(p).unwrap_or(false));

    // Apply write (+ enable/disable state for Debian sites-available and RHEL conf.d)
    if !paths.is_debian {
        if prev_disabled_existed {
            let _ = target.remove_file(&disabled_path);
        }
        save_site(target, name, content)?;
        if !enable {
            disable_site(target, name)?;
        }
    } else {
        save_site(target, name, content)?;
        if enable {
            enable_site(target, name)?;
        }
    }

    // Validate before keeping or reloading
    let test = test_config(target);
    if !test.success {
        // Roll back to prior state
        if let Some(ref sp) = standalone_path {
            if let Some(ref old) = prev_standalone {
                let _ = target.write_file(sp, old);
            }
        } else {
            if let Some(ref old) = prev_avail {
                let _ = target.write_file(&avail_path, old);
            } else if !prev_avail_existed {
                let _ = target.remove_file(&avail_path);
            }
            if !paths.is_debian {
                if let Some(ref old) = prev_disabled {
                    let _ = target.write_file(&disabled_path, old);
                } else if !prev_disabled_existed {
                    let _ = target.remove_file(&disabled_path);
                }
            }
            if let Some(ref lp) = enabled_link_path {
                if prev_link_existed && !prev_avail_existed {
                    // leave existing link alone
                } else if prev_link_existed {
                    let _ = target.symlink(&avail_path, lp);
                } else {
                    let _ = target.remove_file(lp);
                }
            }
        }
        return Err(format!("Configuration test failed — changes rolled back:\n{}", test.output));
    }

    if do_reload {
        let reload_msg = reload(target)?;
        Ok(ApplySiteResult {
            message: format!("Site {} saved, validated, and applied ({})", name, reload_msg),
            test_output: test.output,
            reloaded: true,
        })
    } else {
        Ok(ApplySiteResult {
            message: format!("Site {} saved and validated", name),
            test_output: test.output,
            reloaded: false,
        })
    }
}

/// Ensure standard admin and WolfProxy install paths are visible even under
/// `sudo`'s `secure_path`, and prefer POSIX `command -v` over `which` (absent
/// on some minimal images).
const PROXY_PATH_PREFIX: &str = "PATH=\"$PATH:/usr/local/sbin:/usr/local/bin:/usr/sbin:/sbin:/opt/wolfproxy/target/release:/opt/wolfproxy\"; export PATH; ";

/// Run config test — tries whichever of nginx/wolfproxy is actually
/// installed on the target. The earlier version returned the
/// `nginx: not found` message verbatim because `exec_full` returns
/// Ok even when the shell reports a missing binary (exit 127). We
/// now check with `command -v` first so a host with only wolfproxy
/// installed reaches the wolfproxy test path.
pub fn test_config(target: &ExecTarget) -> ConfigTestResult {
    let nginx_present = target.exec(&format!("{PROXY_PATH_PREFIX}command -v nginx 2>/dev/null"))
        .map(|s| !s.trim().is_empty()).unwrap_or(false);
    let wolfproxy_present = target.exec(&format!("{PROXY_PATH_PREFIX}command -v wolfproxy 2>/dev/null"))
        .map(|s| !s.trim().is_empty()).unwrap_or(false);

    // Try nginx -t when nginx is actually installed.
    if nginx_present
        && let Ok((output, stderr, success)) = target.exec_full(&format!("{PROXY_PATH_PREFIX}nginx -t 2>&1")) {
            let combined = if stderr.is_empty() { output }
                           else { format!("{}\n{}", output, stderr) };
            // If success, we're done. If failure AND the error is the
            // classic "command not found" race (binary disappeared
            // between `command -v` and exec — e.g. mid-uninstall), fall
            // through to wolfproxy. Otherwise return the real nginx
            // failure to the user.
            if success || !looks_like_command_not_found(&combined) {
                return ConfigTestResult { success, output: combined.trim().to_string() };
            }
        }

    if wolfproxy_present {
        // `--config` points the test at the deployed config (the test runs in
        // an arbitrary cwd, and wolfproxy reads ./wolfproxy.toml by default).
        // `timeout` is a hard safety net for pre-v0.4.7 wolfproxy binaries that
        // ignored argv and started a *full server* on `--test` — when the
        // service was down that bound :80 and orphaned a listener (klasSponsor
        // 2026-06). On a fixed binary `--test` validates and exits in <1s; on an
        // old one timeout TERMs the stray instead of letting it hang/orphan.
        if let Ok((output, stderr, success)) = target.exec_full(
            &format!("{PROXY_PATH_PREFIX}timeout 10 wolfproxy --test --config /opt/wolfproxy/wolfproxy.toml 2>&1")
        ) {
            let combined = if stderr.is_empty() { output }
                           else { format!("{}\n{}", output, stderr) };
            return ConfigTestResult { success, output: combined.trim().to_string() };
        }
    }

    // Neither installed — surface a clear message rather than the
    // shell's raw `command not found` so the operator knows what to do.
    let hint = match (nginx_present, wolfproxy_present) {
        (false, false) => "Neither nginx nor wolfproxy is installed on this node. Install one before running a config test.",
        (true,  _)     => "nginx is installed but `nginx -t` could not be executed. Check service permissions.",
        (false, true)  => "wolfproxy is installed but `wolfproxy --test` could not be executed. Check binary permissions.",
    };
    ConfigTestResult {
        success: false,
        output: hint.to_string(),
    }
}

/// Heuristic: did the shell output indicate the requested binary
/// wasn't found? Different shells phrase this slightly differently —
/// dash says "sh: 1: nginx: not found", bash says "nginx: command
/// not found", busybox says "nginx: not found". All include "not
/// found".
fn looks_like_command_not_found(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    lower.contains("not found") || lower.contains("no such file or directory")
}

/// Reload nginx/wolfproxy — runs test first, only reloads if test passes
pub fn reload(target: &ExecTarget) -> Result<String, String> {
    let test = test_config(target);
    if !test.success {
        return Err(format!("Config test failed, not reloading:\n{}", test.output));
    }

    // Prefer a GRACEFUL reload — these signal the running server to re-read its
    // config without tearing down listeners, so existing connections survive.
    // nginx reloads gracefully via SIGHUP. wolfproxy is deliberately NOT tried
    // here: from v0.4.18 its unit has an ExecReload, but that SIGHUP only swaps
    // TLS certificates — routing is built at startup — so a "successful"
    // reload would leave the operator's site edit unapplied. Site changes go
    // to the restart path below.
    let wolfproxy_active = target.exec("systemctl is-active --quiet wolfproxy 2>/dev/null").is_ok();
    if !wolfproxy_active
        && target.exec("systemctl reload nginx 2>/dev/null || nginx -s reload 2>/dev/null").is_ok()
    {
        return Ok("Configuration reloaded successfully".to_string());
    }

    // No graceful path available — wolfproxy can only apply config via a full
    // restart, which briefly drops every connection through the proxy. wabil
    // 2026-06-17: when the operator's own WolfStack UI transits that proxy, a
    // *synchronous* restart inside this handler kills the very connection
    // carrying the response, so the browser sees a bare "Failed to fetch" even
    // though the restart succeeded (and the operator wrongly concludes the
    // reload hit the wrong node). Config already passed `--test` above, so the
    // restart is safe to schedule: detach it with a short delay so this HTTP
    // response escapes the proxy *before* it goes down. The blip then
    // reconnects transparently.
    //
    // `nohup … &` + redirected stdio fully detaches the child from the exec
    // shell so `target.exec` returns immediately instead of waiting on the
    // restart (and on the connection it is about to sever). nohup is in
    // coreutils — effectively always present wherever systemctl is — so this
    // doesn't hard-fail the way `setsid` would on a minimal host.
    let scheduled = target.exec(
        "nohup sh -c 'sleep 1; systemctl restart wolfproxy' >/dev/null 2>&1 < /dev/null &",
    );
    match scheduled {
        Ok(_) => Ok("Configuration test passed — WolfProxy is restarting to apply it. \
                     A brief connection blip is expected if this UI is served through the proxy; \
                     it will reconnect on its own.".to_string()),
        Err(e) => Err(format!("Failed to schedule WolfProxy restart: {}", e)),
    }
}

/// Read recent nginx error log lines
pub fn error_log(target: &ExecTarget, lines: usize) -> Vec<String> {
    let n = lines.min(500);
    match target.exec(&format!("tail -n {} /var/log/nginx/error.log 2>/dev/null", n)) {
        Ok(output) => output.lines().map(|l| l.to_string()).collect(),
        Err(_) => Vec::new(),
    }
}

/// Bootstrap nginx — create directories and a default site config if not present
pub fn bootstrap_nginx(target: &ExecTarget) -> Result<String, String> {
    // Ensure directories exist
    let paths = nginx_paths(target);
    let _ = target.exec(&format!("mkdir -p '{}'", paths.sites_available));
    if let Some(enabled) = paths.sites_enabled {
        let _ = target.exec(&format!("mkdir -p '{}'", enabled));
    }

    // Create a default site config only if no configs exist yet
    let existing = target.list_dir(paths.sites_available).unwrap_or_default();
    let has_configs = existing.iter().any(|f| !f.starts_with('.'));
    if !has_configs {
        let default_config = "server {\n    listen 80 default_server;\n    listen [::]:80 default_server;\n    server_name _;\n\n    root /var/www/html;\n    index index.html index.htm;\n\n    location / {\n        try_files $uri $uri/ =404;\n    }\n}\n";
        let config_name = if paths.is_debian { "default" } else { "default.conf" };
        let config_path = format!("{}/{}", paths.sites_available, config_name);
        target.write_file(&config_path, default_config)?;

        // Enable on Debian
        if paths.is_debian
            && let Some(enabled_dir) = paths.sites_enabled {
                let enabled_path = format!("{}/{}", enabled_dir, config_name);
                let _ = target.symlink(&config_path, &enabled_path);
            }

        Ok("Default site configuration created".to_string())
    } else {
        Ok("Configuration already exists — not overwriting".to_string())
    }
}

const META_PREFIX: &str = "# wolfstack-meta: ";

/// Reject characters that could break out of nginx directive values or inject blocks.
fn ensure_safe_directive_value(field: &str, value: &str) -> Result<(), String> {
    if value.chars().any(|c| matches!(c, '\r' | '\n' | '\0' | ';' | '{' | '}')) {
        return Err(format!("{} contains disallowed characters (newlines, braces, or semicolons)", field));
    }
    Ok(())
}

/// Sanitize an identifier so it matches WolfProxy's `upstream\s+(\w+)` regex (`[A-Za-z0-9_]+`).
fn sanitize_upstream_pool_name(server_name: &str) -> String {
    let first = server_name.split_whitespace().next().unwrap_or("site");
    let mut cleaned = String::with_capacity(first.len());
    for c in first.chars() {
        if c.is_ascii_alphanumeric() {
            cleaned.push(c.to_ascii_lowercase());
        } else {
            cleaned.push('_');
        }
    }
    let trimmed = cleaned.trim_matches('_');
    if trimmed.is_empty() {
        "ws_pool_site".to_string()
    } else {
        format!("ws_pool_{}", trimmed)
    }
}

/// Escape regex metacharacters for a cookie name inside an Nginx `map` PCRE pattern.
fn escape_nginx_regex(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        if matches!(c, '.' | '+' | '*' | '?' | '^' | '$' | '(' | ')' | '[' | ']' | '{' | '}' | '|' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Normalise one upstream target's host/port (`http://10.10.10.5:3000/foo` -> host=`10.10.10.5`, port=`3000`).
fn normalise_upstream_target(raw: &NginxUpstreamTarget) -> Result<NginxUpstreamTarget, String> {
    let mut t = raw.clone();
    let mut addr = t.address.trim().to_string();
    ensure_safe_directive_value("Upstream address", &addr)?;
    if let Some(rest) = addr.strip_prefix("https://") {
        addr = rest.to_string();
    } else if let Some(rest) = addr.strip_prefix("http://") {
        addr = rest.to_string();
    }
    if let Some((host_part, _path)) = addr.split_once('/') {
        addr = host_part.to_string();
    }
    if addr.is_empty() {
        return Err("Upstream address cannot be empty".to_string());
    }

    // Parse `[ipv6]:port` or `host:port` if embedded in address.
    if addr.starts_with('[') {
        if let Some(end_bracket) = addr.find(']') {
            let after = &addr[end_bracket + 1..];
            if let Some(port_str) = after.strip_prefix(':') {
                if let Ok(p) = port_str.parse::<u16>()
                    && t.port == 3000 && p > 0 {
                        t.port = p;
                    }
                addr = addr[..=end_bracket].to_string();
            }
        }
    } else if addr.matches(':').count() == 1 {
        if let Some((h, p_str)) = addr.rsplit_once(':')
            && let Ok(p) = p_str.parse::<u16>() {
                if p == 0 {
                    return Err("Upstream port must be between 1 and 65535".to_string());
                }
                // Honour explicit port typed into address if user left default 3000 or matched
                t.port = p;
                addr = h.to_string();
            }
    } else if addr.contains(':') && !addr.starts_with('[') {
        // Bare IPv6 literal -> wrap in brackets for nginx `server [::1]:3000;`
        addr = format!("[{}]", addr);
    }

    if addr.is_empty() {
        return Err("Upstream address cannot be empty".to_string());
    }
    if t.port == 0 {
        return Err(format!("Upstream '{}' port must be between 1 and 65535", addr));
    }
    if let Some(ref lbl) = t.label {
        ensure_safe_directive_value("Upstream label", lbl)?;
        let clean_lbl: String = lbl.chars().filter(|c| !matches!(c, '{' | '}' | '\r' | '\n')).collect();
        t.label = if clean_lbl.trim().is_empty() { None } else { Some(clean_lbl.trim().to_string()) };
    }
    if t.weight == 0 {
        t.weight = 1;
    }
    t.address = addr;
    Ok(t)
}

/// Validate and normalise site parameters before generating Nginx / WolfProxy config.
pub fn validate_site_params(params: &NginxSiteParams) -> Result<NginxSiteParams, String> {
    let mut p = params.clone();
    p.server_name = p.server_name.split_whitespace().collect::<Vec<_>>().join(" ");
    if p.server_name.is_empty() {
        return Err("Server name is required".to_string());
    }
    ensure_safe_directive_value("Server name", &p.server_name)?;

    if p.listen_port == 0 {
        return Err("Listen port must be between 1 and 65535".to_string());
    }

    p.ssl_cert = p.ssl_cert.as_ref().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    p.ssl_key = p.ssl_key.as_ref().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    p.proxy_pass = p.proxy_pass.as_ref().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    p.root = p.root.as_ref().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());

    if let Some(ref c) = p.ssl_cert { ensure_safe_directive_value("SSL certificate path", c)?; }
    if let Some(ref k) = p.ssl_key { ensure_safe_directive_value("SSL key path", k)?; }
    if let Some(ref pr) = p.proxy_pass { ensure_safe_directive_value("Proxy pass", pr)?; }
    if let Some(ref r) = p.root { ensure_safe_directive_value("Document root", r)?; }

    p.backend_scheme = if p.backend_scheme.trim().eq_ignore_ascii_case("https") {
        "https".to_string()
    } else {
        "http".to_string()
    };

    p.lb_method = match p.lb_method.trim().to_ascii_lowercase().as_str() {
        "ip_hash" => "ip_hash".to_string(),
        "least_conn" => "least_conn".to_string(),
        "cookie_hash" => "cookie_hash".to_string(),
        "" | "round_robin" => "round_robin".to_string(),
        other => return Err(format!("Unsupported load balancing method '{}'", other)),
    };

    if p.lb_method == "cookie_hash" {
        let cookie = p.sticky_cookie_name.as_deref().unwrap_or("connect.sid").trim().to_string();
        let cookie = if cookie.is_empty() { "connect.sid".to_string() } else { cookie };
        ensure_safe_directive_value("Sticky cookie name", &cookie)?;
        if !cookie.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)) {
            return Err("Sticky cookie name may only contain letters, numbers, '.', '_', and '-'".to_string());
        }
        p.sticky_cookie_name = Some(cookie);
    } else if let Some(ref c) = p.sticky_cookie_name {
        let trimmed = c.trim().to_string();
        p.sticky_cookie_name = if trimmed.is_empty() { None } else { Some(trimmed) };
    }

    let mut clean_upstreams = Vec::with_capacity(p.upstreams.len());
    for u in &p.upstreams {
        if u.address.trim().is_empty() {
            continue;
        }
        clean_upstreams.push(normalise_upstream_target(u)?);
    }
    p.upstreams = clean_upstreams;

    Ok(p)
}

/// Generate a validated nginx / WolfProxy site config with metadata header.
pub fn generate_site_config_checked(params: &NginxSiteParams) -> Result<String, String> {
    let p = validate_site_params(params)?;
    let mut config = String::new();

    if let Ok(meta_json) = serde_json::to_string(&p) {
        let safe_meta = meta_json.replace(['\r', '\n'], "");
        config.push_str(&format!("{}{}\n", META_PREFIX, safe_meta));
    }

    let pool_name = sanitize_upstream_pool_name(&p.server_name);
    let has_upstreams = !p.upstreams.is_empty();

    if has_upstreams {
        if p.lb_method == "cookie_hash" {
            let cookie_name = p.sticky_cookie_name.as_deref().unwrap_or("connect.sid");
            let regex_cookie = escape_nginx_regex(cookie_name);
            config.push_str(&format!(
                "map $http_cookie $ws_sticky_{pool} {{\n    \"~*(?:^|;\\s*){cookie}=([^;]+)\" $1;\n    default $remote_addr;\n}}\n\n",
                pool = pool_name,
                cookie = regex_cookie
            ));
        }

        // WolfProxy parses upstreams via `upstream\s+(\w+)\s*\{([^}]+)\}` so keep
        // pool_name `[a-z0-9_]+` and never place `{` or `}` inside comments here.
        config.push_str(&format!("upstream {} {{\n", pool_name));
        match p.lb_method.as_str() {
            "ip_hash" => config.push_str("    ip_hash;\n"),
            "least_conn" => config.push_str("    least_conn;\n"),
            "cookie_hash" => config.push_str(&format!("    hash $ws_sticky_{} consistent;\n", pool_name)),
            _ => {}
        }
        for target in &p.upstreams {
            if let Some(ref lbl) = target.label {
                config.push_str(&format!("    # Target: {}\n", lbl));
            }
            let mut line = format!("    server {}:{}", target.address, target.port);
            if target.weight > 1 {
                line.push_str(&format!(" weight={}", target.weight));
            }
            if target.max_fails > 0 {
                line.push_str(&format!(
                    " max_fails={} fail_timeout={}s",
                    target.max_fails,
                    target.fail_timeout_secs.max(1)
                ));
            }
            if target.backup {
                line.push_str(" backup");
            }
            line.push_str(";\n");
            config.push_str(&line);
        }
        if p.keepalive > 0 {
            config.push_str(&format!("    keepalive {};\n", p.keepalive));
        }
        config.push_str("}\n\n");
    }

    config.push_str("server {\n");

    // Always write the IPv6 port explicitly. nginx reads an address with no
    // port as port 80, so the old `listen [::] ssl;` (written whenever SSL
    // was ticked with port 443) put TLS on [::]:80. WolfProxy follows the
    // same rule, saw port 80 claimed as HTTPS, and then collided with its
    // own plain-HTTP listener on :80 (klas, 2026-10-12).
    let port = if p.ssl && p.listen_port == 80 { 443 } else { p.listen_port };
    let ssl = if p.ssl { " ssl" } else { "" };
    config.push_str(&format!("    listen {}{};\n", port, ssl));
    config.push_str(&format!("    listen [::]:{}{};\n", port, ssl));

    config.push_str(&format!("    server_name {};\n", p.server_name));
    config.push('\n');

    if p.ssl {
        if let Some(ref cert) = p.ssl_cert {
            config.push_str(&format!("    ssl_certificate {};\n", cert));
        }
        if let Some(ref key) = p.ssl_key {
            config.push_str(&format!("    ssl_certificate_key {};\n", key));
        }
        config.push_str("    ssl_protocols TLSv1.2 TLSv1.3;\n");
        config.push_str("    ssl_ciphers HIGH:!aNULL:!MD5;\n");
        config.push('\n');
    }

    if has_upstreams {
        config.push_str("    location / {\n");
        config.push_str(&format!("        proxy_pass {}://{};\n", p.backend_scheme, pool_name));
        config.push_str("        proxy_set_header Host $host;\n");
        config.push_str("        proxy_set_header X-Real-IP $remote_addr;\n");
        config.push_str("        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n");
        config.push_str("        proxy_set_header X-Forwarded-Proto $scheme;\n");
        config.push_str("        proxy_http_version 1.1;\n");
        if p.websocket {
            config.push_str("        proxy_set_header Upgrade $http_upgrade;\n");
            config.push_str("        proxy_set_header Connection \"upgrade\";\n");
        } else if p.keepalive > 0 {
            config.push_str("        proxy_set_header Connection \"\";\n");
        }
        if p.upstreams.len() > 1 {
            config.push_str("        proxy_next_upstream error timeout http_502 http_503 http_504;\n");
        }
        config.push_str("    }\n");
    } else if let Some(ref proxy) = p.proxy_pass {
        config.push_str("    location / {\n");
        config.push_str(&format!("        proxy_pass {};\n", proxy));
        config.push_str("        proxy_set_header Host $host;\n");
        config.push_str("        proxy_set_header X-Real-IP $remote_addr;\n");
        config.push_str("        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n");
        config.push_str("        proxy_set_header X-Forwarded-Proto $scheme;\n");
        config.push_str("        proxy_http_version 1.1;\n");
        if p.websocket {
            config.push_str("        proxy_set_header Upgrade $http_upgrade;\n");
            config.push_str("        proxy_set_header Connection \"upgrade\";\n");
        }
        config.push_str("    }\n");
    } else if let Some(ref root) = p.root {
        config.push_str(&format!("    root {};\n", root));
        config.push_str("    index index.html index.htm;\n");
        config.push('\n');
        config.push_str("    location / {\n");
        config.push_str("        try_files $uri $uri/ =404;\n");
        config.push_str("    }\n");
    }

    config.push_str("}\n");

    // Add HTTP->HTTPS redirect if SSL is enabled
    if p.ssl {
        config.push('\n');
        config.push_str("server {\n");
        config.push_str("    listen 80;\n");
        config.push_str("    listen [::]:80;\n");
        config.push_str(&format!("    server_name {};\n", p.server_name));
        config.push_str("    return 301 https://$host$request_uri;\n");
        config.push_str("}\n");
    }

    Ok(config)
}

/// Generate a basic nginx site config from form parameters
pub fn generate_site_config(params: &NginxSiteParams) -> String {
    generate_site_config_checked(params).unwrap_or_else(|_| String::new())
}

/// Summary extracted from any site config for the sites table.
struct SiteSummary {
    server_names: Vec<String>,
    targets_summary: Vec<String>,
    lb_method: Option<String>,
    ssl: bool,
    listen_ports: Vec<u16>,
    server_block_count: usize,
}

fn summarize_site_config(content: &str) -> SiteSummary {
    let (parsed_opt, _is_multi, block_count) = parse_site_for_editor(content);
    let mut server_names = Vec::new();
    let mut targets_summary = Vec::new();
    let mut lb_method: Option<String> = None;
    let mut ssl = false;
    let mut listen_ports: Vec<u16> = Vec::new();

    if let Some(ref p) = parsed_opt {
        server_names = p.server_name.split_whitespace().map(|s| s.to_string()).collect();
        if !p.upstreams.is_empty() {
            for u in &p.upstreams {
                if let Some(ref lbl) = u.label {
                    targets_summary.push(format!("{} ({}:{})", lbl, u.address, u.port));
                } else {
                    targets_summary.push(format!("{}:{}", u.address, u.port));
                }
            }
            lb_method = Some(p.lb_method.clone());
        } else if let Some(ref pp) = p.proxy_pass {
            targets_summary.push(pp.clone());
        } else if let Some(ref r) = p.root {
            targets_summary.push(format!("static: {}", r));
        }
        ssl = p.ssl;
        listen_ports.push(if p.ssl && p.listen_port == 80 { 443 } else { p.listen_port });
        return SiteSummary {
            server_names,
            targets_summary,
            lb_method,
            ssl,
            listen_ports,
            server_block_count: block_count,
        };
    }

    // Fallback scan for multi-vhost files (e.g. `default`)
    let mut seen_names: BTreeSet<String> = BTreeSet::new();
    let mut seen_targets: BTreeSet<String> = BTreeSet::new();
    let mut seen_ports: BTreeSet<u16> = BTreeSet::new();
    for raw_line in content.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim().trim_end_matches(';').trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("server_name").filter(|r| r.starts_with(char::is_whitespace)) {
            for tok in rest.split_whitespace() {
                if !tok.is_empty() && seen_names.insert(tok.to_string()) {
                    server_names.push(tok.to_string());
                }
            }
        } else if let Some(rest) = line.strip_prefix("proxy_pass").filter(|r| r.starts_with(char::is_whitespace)) {
            let tgt = rest.trim().to_string();
            if !tgt.is_empty() && seen_targets.insert(tgt.clone()) {
                targets_summary.push(tgt);
            }
        } else if line.starts_with("listen") && line[6..].starts_with(char::is_whitespace) {
            if line.contains("ssl") {
                ssl = true;
            }
            for tok in line.split_whitespace().skip(1) {
                let candidate = tok.rsplit(':').next().unwrap_or(tok);
                if let Ok(port) = candidate.parse::<u16>()
                    && seen_ports.insert(port) {
                        listen_ports.push(port);
                    }
            }
        } else if line == "ip_hash" {
            lb_method = Some("ip_hash".to_string());
        } else if line == "least_conn" {
            lb_method.get_or_insert_with(|| "least_conn".to_string());
        } else if line.starts_with("hash ") && line.contains("consistent") {
            lb_method.get_or_insert_with(|| "cookie_hash".to_string());
        }
    }

    SiteSummary {
        server_names,
        targets_summary,
        lb_method,
        ssl,
        listen_ports,
        server_block_count: block_count,
    }
}

/// Count top-level `server { ... }` blocks and detect multi-vhost configs.
/// An HTTP->HTTPS 301 redirect `server {}` paired with a single primary vhost does NOT count
/// as multi-vhost so generated HTTPS sites re-open in the visual builder cleanly.
fn count_server_blocks(content: &str) -> (usize, bool) {
    let mut total = 0usize;
    let mut primary = 0usize;
    let mut in_server = false;
    let mut depth = 0i32;
    let mut block_buf = String::new();

    for raw in content.lines() {
        let code = raw.split('#').next().unwrap_or("").trim();
        if code.is_empty() {
            continue;
        }
        if !in_server && code.starts_with("server") && code[6..].trim_start().starts_with('{') {
            in_server = true;
            total += 1;
            block_buf.clear();
        }
        if in_server {
            block_buf.push_str(code);
            block_buf.push('\n');
            for ch in code.chars() {
                if ch == '{' { depth += 1; }
                else if ch == '}' { depth -= 1; }
            }
            if depth <= 0 {
                in_server = false;
                depth = 0;
                let is_redirect_only = block_buf.contains("return 301 https://")
                    && !block_buf.contains("proxy_pass")
                    && !block_buf.contains("root ");
                if !is_redirect_only {
                    primary += 1;
                }
            }
        }
    }
    (total, primary > 1)
}

/// Parse an nginx site file into visual-editor parameters when possible.
/// Returns `(params, is_multi_vhost, server_block_count)`.
pub fn parse_site_for_editor(content: &str) -> (Option<NginxSiteParams>, bool, usize) {
    let (block_count, is_multi_vhost) = count_server_blocks(content);

    // 1. Prefer `# wolfstack-meta: <json>` written by WolfStack itself.
    for line in content.lines() {
        if let Some(json_str) = line.strip_prefix(META_PREFIX)
            && let Ok(mut parsed) = serde_json::from_str::<NginxSiteParams>(json_str.trim()) {
                if let Ok(validated) = validate_site_params(&parsed) {
                    parsed = validated;
                }
                return (Some(parsed), is_multi_vhost, block_count);
            }
    }

    // 2. Refuse visual conversion on multi-vhost files (such as `/etc/nginx/sites-enabled/default`)
    // so saving from the visual builder can never accidentally drop sibling server blocks.
    if is_multi_vhost || block_count == 0 {
        return (None, is_multi_vhost, block_count);
    }

    // 3. Heuristic parse of a single-vhost hand-written or legacy WolfStack config.
    let mut server_name = String::new();
    let mut listen_port = 80u16;
    let mut ssl = false;
    let mut ssl_cert: Option<String> = None;
    let mut ssl_key: Option<String> = None;
    let mut proxy_pass: Option<String> = None;
    let mut root: Option<String> = None;
    let mut lb_method = "round_robin".to_string();
    let mut sticky_cookie_name: Option<String> = None;
    let mut websocket = false;
    let mut keepalive = 32u32;
    let mut upstreams_map: std::collections::HashMap<String, (String, Vec<NginxUpstreamTarget>, u32)> =
        std::collections::HashMap::new();

    // Parse upstream blocks first.
    let mut current_upstream: Option<String> = None;
    for raw in content.lines() {
        let code = raw.split('#').next().unwrap_or("").trim();
        if code.is_empty() { continue; }
        if current_upstream.is_none() {
            if let Some(rest) = code.strip_prefix("upstream").filter(|r| r.starts_with(char::is_whitespace)) {
                let name = rest.trim().trim_end_matches('{').trim().to_string();
                if !name.is_empty() {
                    upstreams_map.insert(name.clone(), ("round_robin".to_string(), Vec::new(), 32));
                    current_upstream = Some(name);
                }
            }
        } else if let Some(ref uname) = current_upstream.clone() {
            if code.starts_with('}') {
                current_upstream = None;
                continue;
            }
            if let Some(entry) = upstreams_map.get_mut(uname) {
                let clean = code.trim_end_matches(';').trim();
                if clean == "ip_hash" {
                    entry.0 = "ip_hash".to_string();
                } else if clean == "least_conn" {
                    entry.0 = "least_conn".to_string();
                } else if clean.starts_with("hash ") && clean.contains("consistent") {
                    entry.0 = "cookie_hash".to_string();
                } else if let Some(ka) = clean.strip_prefix("keepalive").filter(|r| r.starts_with(char::is_whitespace)) {
                    if let Ok(v) = ka.trim().parse::<u32>() {
                        entry.2 = v;
                    }
                } else if let Some(srv) = clean.strip_prefix("server").filter(|r| r.starts_with(char::is_whitespace)) {
                    let parts: Vec<&str> = srv.split_whitespace().collect();
                    if let Some(addr_tok) = parts.first() {
                        let mut target = NginxUpstreamTarget {
                            address: addr_tok.to_string(),
                            port: 80,
                            weight: 1,
                            max_fails: 3,
                            fail_timeout_secs: 30,
                            backup: false,
                            label: None,
                        };
                        if let Some((h, p)) = addr_tok.rsplit_once(':')
                            && let Ok(port_num) = p.parse::<u16>() {
                                target.address = h.to_string();
                                target.port = port_num;
                            }
                        for opt in parts.iter().skip(1) {
                            if let Some(v) = opt.strip_prefix("weight=") {
                                target.weight = v.parse().unwrap_or(1);
                            } else if let Some(v) = opt.strip_prefix("max_fails=") {
                                target.max_fails = v.parse().unwrap_or(3);
                            } else if let Some(v) = opt.strip_prefix("fail_timeout=") {
                                target.fail_timeout_secs = v.trim_end_matches('s').parse().unwrap_or(30);
                            } else if *opt == "backup" {
                                target.backup = true;
                            }
                        }
                        entry.1.push(target);
                    }
                }
            }
        }
    }

    // Parse directives inside server {} (excluding HTTP->HTTPS redirect blocks)
    for raw in content.lines() {
        let line = raw.split('#').next().unwrap_or("").trim().trim_end_matches(';').trim();
        if line.is_empty() { continue; }
        if let Some(rest) = line.strip_prefix("server_name").filter(|r| r.starts_with(char::is_whitespace)) {
            if server_name.is_empty() {
                server_name = rest.split_whitespace().collect::<Vec<_>>().join(" ");
            }
        } else if line.starts_with("listen") && line[6..].starts_with(char::is_whitespace) {
            let has_ssl = line.split_whitespace().any(|t| t == "ssl");
            if has_ssl { ssl = true; }
            for tok in line.split_whitespace().skip(1) {
                let candidate = tok.rsplit(':').next().unwrap_or(tok);
                if let Ok(port_num) = candidate.parse::<u16>() {
                    if has_ssl || !ssl {
                        listen_port = port_num;
                    }
                    break;
                }
            }
        } else if let Some(rest) = line.strip_prefix("ssl_certificate_key").filter(|r| r.starts_with(char::is_whitespace)) {
            ssl_key = Some(rest.trim().to_string());
        } else if let Some(rest) = line.strip_prefix("ssl_certificate").filter(|r| r.starts_with(char::is_whitespace)) {
            ssl_cert = Some(rest.trim().to_string());
        } else if let Some(rest) = line.strip_prefix("proxy_pass").filter(|r| r.starts_with(char::is_whitespace)) {
            proxy_pass = Some(rest.trim().to_string());
        } else if let Some(rest) = line.strip_prefix("root").filter(|r| r.starts_with(char::is_whitespace)) {
            root = Some(rest.trim().to_string());
        } else if line.contains("$http_upgrade") {
            websocket = true;
        }
    }

    if server_name.is_empty() {
        return (None, false, block_count);
    }

    let mut parsed_upstreams = Vec::new();
    let mut backend_scheme = "http".to_string();
    if let Some(ref pp) = proxy_pass {
        if pp.starts_with("https://") {
            backend_scheme = "https".to_string();
        }
        let host_part = pp
            .strip_prefix("https://")
            .or_else(|| pp.strip_prefix("http://"))
            .unwrap_or(pp)
            .split('/')
            .next()
            .unwrap_or("");
        if let Some((method, servers, ka)) = upstreams_map.remove(host_part) {
            lb_method = method;
            parsed_upstreams = servers;
            keepalive = ka;
            if lb_method == "cookie_hash" {
                sticky_cookie_name = Some("connect.sid".to_string());
            }
        } else if let Some((h, p)) = host_part.rsplit_once(':')
            && let Ok(port_num) = p.parse::<u16>() {
                parsed_upstreams.push(NginxUpstreamTarget {
                    address: h.to_string(),
                    port: port_num,
                    weight: 1,
                    max_fails: 3,
                    fail_timeout_secs: 30,
                    backup: false,
                    label: None,
                });
            }
    }

    (Some(NginxSiteParams {
        server_name,
        listen_port,
        ssl,
        ssl_cert,
        ssl_key,
        proxy_pass: if parsed_upstreams.is_empty() { proxy_pass } else { None },
        root,
        upstreams: parsed_upstreams,
        backend_scheme,
        lb_method,
        sticky_cookie_name,
        websocket,
        keepalive,
    }), false, block_count)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params(listen_port: u16, ssl: bool) -> NginxSiteParams {
        NginxSiteParams {
            server_name: "example.com".to_string(),
            listen_port,
            ssl,
            ssl_cert: Some("/etc/ssl/a.pem".to_string()),
            ssl_key: Some("/etc/ssl/a.key".to_string()),
            proxy_pass: Some("http://127.0.0.1:8080".to_string()),
            root: None,
            upstreams: vec![],
            backend_scheme: "http".to_string(),
            lb_method: "round_robin".to_string(),
            sticky_cookie_name: None,
            websocket: true,
            keepalive: 32,
        }
    }

    fn target(addr: &str, port: u16) -> NginxUpstreamTarget {
        NginxUpstreamTarget {
            address: addr.to_string(),
            port,
            weight: 1,
            max_fails: 3,
            fail_timeout_secs: 30,
            backup: false,
            label: None,
        }
    }

    /// Every listen line must carry an explicit port: a bare `[::]` means
    /// port 80 to nginx and WolfProxy, whatever the site intended.
    fn assert_no_bare_ipv6_listen(cfg: &str) {
        for line in cfg.lines().map(str::trim).filter(|l| l.starts_with("listen [::]")) {
            assert!(line.starts_with("listen [::]:"), "IPv6 listen without a port: {line}");
        }
    }

    #[test]
    fn ssl_on_443_listens_on_443_for_both_families() {
        let cfg = generate_site_config(&params(443, true));
        assert!(cfg.contains("    listen 443 ssl;\n"));
        assert!(cfg.contains("    listen [::]:443 ssl;\n"));
        assert!(!cfg.contains("listen 80 ssl") && !cfg.contains("[::]:80 ssl"));
        assert_no_bare_ipv6_listen(&cfg);
    }

    #[test]
    fn ssl_with_port_80_moves_tls_to_443_and_redirects_80() {
        let cfg = generate_site_config(&params(80, true));
        assert!(cfg.contains("    listen 443 ssl;\n"));
        assert!(cfg.contains("    listen [::]:443 ssl;\n"));
        assert!(cfg.contains("    listen 80;\n"));
        assert!(cfg.contains("    listen [::]:80;\n"));
        assert_no_bare_ipv6_listen(&cfg);
    }

    #[test]
    fn plain_http_ports_are_explicit() {
        let cfg = generate_site_config(&params(80, false));
        assert!(cfg.contains("    listen 80;\n"));
        assert!(cfg.contains("    listen [::]:80;\n"));
        assert_no_bare_ipv6_listen(&cfg);

        let cfg = generate_site_config(&params(8080, false));
        assert!(cfg.contains("    listen 8080;\n"));
        assert!(cfg.contains("    listen [::]:8080;\n"));
    }

    #[test]
    fn ssl_on_a_custom_port_keeps_that_port() {
        let cfg = generate_site_config(&params(8443, true));
        assert!(cfg.contains("    listen 8443 ssl;\n"));
        assert!(cfg.contains("    listen [::]:8443 ssl;\n"));
    }

    #[test]
    fn multi_target_upstream_uses_wolfproxy_safe_name_weights_and_backup() {
        let mut p = params(443, true);
        p.server_name = "app-client.example.com".to_string();
        p.proxy_pass = None;
        let mut t1 = target("10.10.10.51", 3000);
        t1.weight = 3;
        t1.label = Some("acme-web-1 (wolfstack-1)".to_string());
        let mut t2 = target("10.10.10.52", 3000);
        t2.backup = true;
        t2.label = Some("acme-web-2 (wolfstack-4)".to_string());
        p.upstreams = vec![t1, t2];

        let cfg = generate_site_config_checked(&p).unwrap();
        assert!(cfg.contains("upstream ws_pool_app_client_example_com {\n"));
        assert!(cfg.contains("    # Target: acme-web-1 (wolfstack-1)\n"));
        assert!(cfg.contains("    server 10.10.10.51:3000 weight=3 max_fails=3 fail_timeout=30s;\n"));
        assert!(cfg.contains("    server 10.10.10.52:3000 max_fails=3 fail_timeout=30s backup;\n"));
        assert!(cfg.contains("    keepalive 32;\n"));
        assert!(cfg.contains("        proxy_pass http://ws_pool_app_client_example_com;\n"));
        assert!(cfg.contains("        proxy_next_upstream error timeout http_502 http_503 http_504;\n"));
        assert_no_bare_ipv6_listen(&cfg);
    }

    #[test]
    fn ip_hash_session_persistence_has_no_braces_in_upstream_body() {
        let mut p = params(80, false);
        p.proxy_pass = None;
        p.lb_method = "ip_hash".to_string();
        p.upstreams = vec![target("10.10.10.60", 3000), target("10.10.10.61", 3000)];

        let cfg = generate_site_config_checked(&p).unwrap();
        assert!(cfg.contains("upstream ws_pool_example_com {\n    ip_hash;\n"));
        let start = cfg.find("upstream ws_pool_example_com {").unwrap();
        let after_open = &cfg[start + "upstream ws_pool_example_com {".len()..];
        let end = after_open.find('}').unwrap();
        assert!(!after_open[..end].contains('{'));
    }

    #[test]
    fn cookie_hash_escapes_dotted_cookie_and_emits_map() {
        let mut p = params(443, true);
        p.proxy_pass = None;
        p.lb_method = "cookie_hash".to_string();
        p.sticky_cookie_name = Some("connect.sid".to_string());
        p.upstreams = vec![target("10.10.10.70", 3000), target("10.10.10.71", 3000)];

        let cfg = generate_site_config_checked(&p).unwrap();
        assert!(cfg.contains("map $http_cookie $ws_sticky_ws_pool_example_com {\n"));
        assert!(cfg.contains("connect\\.sid=([^;]+)"));
        assert!(cfg.contains("    default $remote_addr;\n"));
        assert!(cfg.contains("    hash $ws_sticky_ws_pool_example_com consistent;\n"));
    }

    #[test]
    fn metadata_round_trip_and_multi_vhost_protection() {
        let mut p = params(443, true);
        p.proxy_pass = None;
        p.lb_method = "ip_hash".to_string();
        p.upstreams = vec![target("10.10.10.80", 3000), target("10.10.10.81", 3000)];
        let cfg = generate_site_config_checked(&p).unwrap();

        let (parsed, is_multi, blocks) = parse_site_for_editor(&cfg);
        assert!(!is_multi);
        assert_eq!(blocks, 2); // primary HTTPS + HTTP->HTTPS redirect
        let parsed = parsed.expect("should round-trip wolfstack-meta");
        assert_eq!(parsed.lb_method, "ip_hash");
        assert_eq!(parsed.upstreams.len(), 2);

        let multi = "server {\n listen 80;\n server_name a.com;\n location / { proxy_pass http://10.0.0.1:3000; }\n}\n\nserver {\n listen 80;\n server_name b.com;\n location / { proxy_pass http://10.0.0.2:3001; }\n}\n";
        let (parsed_multi, flag, cnt) = parse_site_for_editor(multi);
        assert!(parsed_multi.is_none());
        assert!(flag);
        assert_eq!(cnt, 2);
    }

    #[test]
    fn rejects_nginx_directive_injection() {
        let mut p = params(80, false);
        p.server_name = "evil.com; return 200 pwned;".to_string();
        assert!(generate_site_config_checked(&p).is_err());

        let mut p2 = params(80, false);
        p2.proxy_pass = None;
        p2.upstreams = vec![target("10.0.0.1\nserver 127.0.0.1", 3000)];
        assert!(generate_site_config_checked(&p2).is_err());
    }
}
