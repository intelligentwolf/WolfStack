// Written by Paul Clevett
// (C)Copyright IntelligentWolf Ltd
// https://wolf.uk.com

//! Integrity verification for Bundler installations referenced by `RUBYOPT`.
//!
//! When Ruby's Bundler activates a bundle (`bundle exec`, `bin/rails`, or
//! `Bundler.setup`), `lib/bundler/shared_helpers.rb` (`set_rubyopt`) exports
//! `RUBYOPT=-r<bundler_lib>/bundler/setup` (or `-rbundler/setup` with
//! `RUBYLIB=<bundler_lib>:...` when the path contains whitespace), so every
//! child process inherits it in `/proc/<pid>/environ`.
//!
//! Gem-installed and rbenv stdlib Bundler live under `/home/...` or `/opt/...`
//! rather than a distro package database, so package ownership alone flags
//! every Rails/Mastodon asset precompile or sidecar process as a critical
//! `compromise_indicator:injected_process`.
//!
//! Trusting `/bundler/setup` by path would let an attacker plant a malicious
//! `bundler/setup.rb` or rewrite `bundler/shared_helpers.rb` in place.
//! Instead, this module verifies the entire `bundler.rb` + `bundler/` tree
//! against the official `bundler-<version>.gem` from rubygems.org (same
//! model as `npm.rs` and `procs::MemfdVerifier`):
//!
//! * gem installs (`.../bundler-<ver>/lib`) must match every `.rb` file
//!   byte-for-byte (`raw_sha256`), with no extra files or symlinks;
//! * non-gem (CRuby stdlib) installs may differ only in `#` comments, omitted
//!   non-`.rb` doc/license files, and safe literal `@built_at` /
//!   `@git_commit_sha` values inside `# begin ivars` .. `# end ivars` of
//!   `bundler/build_metadata.rb`.

use super::npm;
use super::rootfs::RootFs;
use super::sysfiles;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::{LazyLock, Mutex};
use std::time::Instant;

const RUBYGEMS_API: &str = "https://rubygems.org/api/v2/rubygems/bundler/versions/";
const RUBYGEMS_DL: &str = "https://rubygems.org/downloads/";
const MAX_API_BYTES: usize = 1 << 20;
const MAX_GEM_BYTES: usize = 16 << 20;
const MAX_TAR_DATA_BYTES: u64 = 64 << 20;
const MAX_RB_FILE_BYTES: usize = 4 << 20;
const MAX_ENTRIES: usize = 2_000;

/// Verified Bundler manifest cached on disk per version.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PristineBundler {
    pub version: String,
    pub gem_sha256: String,
    /// `rel_under_lib` -> `(raw_sha256, normalized_code_sha256)`.
    pub rb_files: BTreeMap<String, (String, String)>,
    /// Every regular file path under `lib/` belonging to `bundler.rb` or `bundler/`.
    pub all_files: BTreeSet<String>,
}

#[derive(Debug, Clone)]
struct Cached {
    version: String,
    verified_at: i64,
    file_count: usize,
    max_ctime: i64,
}

static CACHE: LazyLock<Mutex<HashMap<(String, String), Cached>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn pristine_dir() -> PathBuf {
    PathBuf::from("/var/lib/wolfstack/gem-pristine")
}

fn pristine_file(version: &str) -> PathBuf {
    pristine_dir().join(format!("bundler@{}.json", version))
}

fn load_pristine(version: &str) -> Option<PristineBundler> {
    let s = std::fs::read_to_string(pristine_file(version)).ok()?;
    let p: PristineBundler = serde_json::from_str(&s).ok()?;
    if p.version != version {
        return None;
    }
    Some(p)
}

fn store_pristine(p: &PristineBundler) {
    use std::os::unix::fs::DirBuilderExt;
    let _ = std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(pristine_dir());
    let path = pristine_file(&p.version);
    let tmp = path.with_extension("json.tmp");
    if let Ok(bytes) = serde_json::to_vec(p)
        && std::fs::write(&tmp, bytes).is_ok()
    {
        let _ = std::fs::rename(&tmp, &path);
    }
}

/// Parse an absolute `RUBYOPT` reference to `bundler/setup(.rb)`.
/// Returns `(target_relative_lib_dir, is_gem_dir)`.
pub fn parse_setup_ref(reference: &str) -> Option<(&str, bool)> {
    if !reference.starts_with('/') {
        return None;
    }
    if reference.split('/').any(|c| c == "..") {
        return None;
    }
    if reference.starts_with("/tmp/")
        || reference.starts_with("/dev/shm/")
        || reference.starts_with("/var/tmp/")
    {
        return None;
    }
    let stripped = reference.strip_suffix(".rb").unwrap_or(reference);
    let prefix = stripped.strip_suffix("/bundler/setup")?;
    let lib_dir = prefix.trim_start_matches('/').trim_end_matches('/');
    if lib_dir.is_empty() {
        return None;
    }
    let is_gem_dir = lib_dir
        .strip_suffix("/lib")
        .and_then(|before_lib| before_lib.rsplit('/').next())
        .is_some_and(|parent| parent.starts_with("bundler-"));
    Some((lib_dir, is_gem_dir))
}

/// Validate a RubyGems version string suitable for URLs and cache filenames.
pub fn valid_gem_version(v: &str) -> bool {
    if v.is_empty() || v.len() > 64 {
        return false;
    }
    if !v
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        return false;
    }
    if v.starts_with('.') || v.ends_with('.') || v.starts_with('-') || v.ends_with('-') {
        return false;
    }
    if v.contains("..") {
        return false;
    }
    let core = v.split('-').next().unwrap_or("");
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() < 3 {
        return false;
    }
    for (idx, p) in parts.iter().enumerate() {
        if p.is_empty() {
            return false;
        }
        if idx < 3 {
            if !p.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
        } else if !p.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return false;
        }
    }
    true
}

/// Extract `Bundler::VERSION` from `bundler/version.rb`.
pub fn extract_bundler_version(version_rb: &str) -> Option<String> {
    for line in version_rb.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') {
            continue;
        }
        let Some(rest) = trimmed.strip_prefix("VERSION") else {
            continue;
        };
        let after_name = rest.trim_start();
        if after_name.len() == rest.len() {
            // Avoid matching e.g. VERSION_FOO.
            if !after_name.starts_with('=') {
                continue;
            }
        }
        let Some(rhs) = after_name.strip_prefix('=') else {
            continue;
        };
        let rhs = rhs.trim_start();
        let quote = match rhs.chars().next() {
            Some(q @ ('"' | '\'')) => q,
            _ => continue,
        };
        let inner = &rhs[1..];
        let Some(end) = inner.find(quote) else {
            continue;
        };
        let tail = inner[end + 1..].trim_start();
        let tail = tail.strip_prefix(".freeze").unwrap_or(tail).trim_start();
        if !tail.is_empty() && !tail.starts_with('#') {
            continue;
        }
        let ver = &inner[..end];
        if valid_gem_version(ver) {
            return Some(ver.to_string());
        }
    }
    None
}

/// When `lib_dir` is inside a `bundler-<ver>/lib` directory, require `<ver>`
/// to match `Bundler::VERSION`.
pub fn dir_version_matches(lib_dir: &str, version: &str) -> bool {
    let Some(before_lib) = lib_dir.strip_suffix("/lib") else {
        return true;
    };
    let Some(parent) = before_lib.rsplit('/').next() else {
        return true;
    };
    match parent.strip_prefix("bundler-") {
        Some(dir_ver) => dir_ver == version,
        None => true,
    }
}

/// Allow only benign literal metadata assignments inside `# begin ivars` ..
/// `# end ivars` of `bundler/build_metadata.rb`.
pub fn is_safe_build_ivar(trimmed: &[u8]) -> bool {
    if trimmed == b"@built_at = nil" {
        return true;
    }
    let after_prefix = trimmed
        .strip_prefix(b"@built_at = \"")
        .or_else(|| trimmed.strip_prefix(b"@git_commit_sha = \""));
    let Some(rest) = after_prefix else {
        return false;
    };
    let inner = rest
        .strip_suffix(b"\".freeze")
        .or_else(|| rest.strip_suffix(b"\""));
    let Some(val) = inner else {
        return false;
    };
    !val.is_empty()
        && val
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b':' | b'T' | b'Z' | b' ' | b'+'))
}

/// Hash a Ruby file after stripping blank lines, `#` comments, and (solely for
/// `bundler/build_metadata.rb`) safe literal ivars inside the build metadata block.
pub fn normalized_code_sha256(rel_path: &str, body: &[u8]) -> String {
    let mut normalized = Vec::with_capacity(body.len());
    let is_build_metadata = rel_path == "bundler/build_metadata.rb";
    let mut in_build_ivars = false;

    for line in body.split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let trimmed = line.trim_ascii();
        if is_build_metadata {
            if trimmed == b"# begin ivars" {
                in_build_ivars = true;
                continue;
            }
            if trimmed == b"# end ivars" {
                in_build_ivars = false;
                continue;
            }
        }
        if trimmed.is_empty() || trimmed.starts_with(b"#") {
            continue;
        }
        if in_build_ivars && is_safe_build_ivar(trimmed) {
            continue;
        }
        normalized.extend_from_slice(trimmed);
        normalized.push(b'\n');
    }

    sysfiles::sha256_hex(&normalized)
}

fn is_lower_hex_sha256(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn build_pristine_from_gem(version: &str, gem_bytes: &[u8], expected_sha: &str) -> Result<PristineBundler, String> {
    let actual_sha = sysfiles::sha256_hex(gem_bytes);
    if actual_sha != expected_sha {
        return Err(format!(
            "bundler-{} gem sha256 mismatch: got {}, expected {}",
            version, actual_sha, expected_sha
        ));
    }
    let outer = npm::tar_files(gem_bytes)?;
    let data_gz = outer
        .into_iter()
        .find(|(name, _)| name == "data.tar.gz" || name == "./data.tar.gz")
        .map(|(_, body)| body)
        .ok_or_else(|| "bundler gem missing data.tar.gz".to_string())?;
    let mut tar = Vec::new();
    {
        use std::io::Read;
        flate2::read::GzDecoder::new(&data_gz[..])
            .take(MAX_TAR_DATA_BYTES)
            .read_to_end(&mut tar)
            .map_err(|e| format!("gunzip data.tar.gz: {}", e))?;
    }
    let mut rb_files = BTreeMap::new();
    let mut all_files = BTreeSet::new();
    for (path, body) in npm::tar_files(&tar)? {
        let Some(rel) = path.strip_prefix("lib/") else {
            continue;
        };
        if rel.is_empty() || rel.starts_with('/') || rel.split('/').any(|c| c == "..") {
            continue;
        }
        if rel != "bundler.rb" && !rel.starts_with("bundler/") {
            continue;
        }
        all_files.insert(rel.to_string());
        if rel.ends_with(".rb") {
            let raw = sysfiles::sha256_hex(&body);
            let code = normalized_code_sha256(rel, &body);
            rb_files.insert(rel.to_string(), (raw, code));
        }
    }
    if !rb_files.contains_key("bundler/setup.rb") || !rb_files.contains_key("bundler.rb") {
        return Err(format!(
            "bundler-{} gem missing bundler.rb or bundler/setup.rb",
            version
        ));
    }
    Ok(PristineBundler {
        version: version.to_string(),
        gem_sha256: actual_sha,
        rb_files,
        all_files,
    })
}

fn fetch_pristine_bundler(version: &str) -> Result<PristineBundler, npm::FetchErr> {
    if !valid_gem_version(version) {
        return Err(npm::FetchErr::NotPublished);
    }
    let meta_url = format!("{}{}.json", RUBYGEMS_API, version);
    let meta_bytes = npm::fetch_bytes(&meta_url, MAX_API_BYTES)?;
    let meta: serde_json::Value = serde_json::from_slice(&meta_bytes)
        .map_err(|e| npm::FetchErr::Other(format!("rubygems metadata: {}", e)))?;
    let expected_sha = meta
        .get("sha")
        .and_then(|v| v.as_str())
        .filter(|s| is_lower_hex_sha256(s))
        .ok_or_else(|| npm::FetchErr::Other("rubygems metadata missing valid sha".into()))?;
    let gem_url = format!("{}bundler-{}.gem", RUBYGEMS_DL, version);
    let gem_bytes = npm::fetch_bytes(&gem_url, MAX_GEM_BYTES)?;
    build_pristine_from_gem(version, &gem_bytes, expected_sha).map_err(npm::FetchErr::Other)
}

/// Walk `bundler.rb` and `bundler/` under `lib_dir`, collecting `rel -> ctime`.
/// Fails closed if `bundler.rb` or `bundler/` is missing, any non-regular/non-dir
/// entry (symlink, FIFO, device, socket) is encountered, or the entry cap is exceeded.
fn collect_tree_stamp(root: &RootFs, lib_dir: &str) -> Option<BTreeMap<String, i64>> {
    let mut out = BTreeMap::new();
    let bundler_rb = root.lstat(&format!("{}/bundler.rb", lib_dir))?;
    if !bundler_rb.is_file() {
        return None;
    }
    out.insert("bundler.rb".to_string(), bundler_rb.ctime);

    let bundler_dir_meta = root.lstat(&format!("{}/bundler", lib_dir))?;
    if !bundler_dir_meta.is_dir() {
        return None;
    }

    let mut stack = vec!["bundler".to_string()];
    while let Some(rel_dir) = stack.pop() {
        let full_dir = format!("{}/{}", lib_dir, rel_dir);
        for e in root.list_dir(&full_dir) {
            if e.name.is_empty() || e.name == "." || e.name == ".." || e.name.contains('/') {
                return None;
            }
            let rel = format!("{}/{}", rel_dir, e.name);
            if e.meta.is_dir() {
                stack.push(rel);
            } else if e.meta.is_file() {
                out.insert(rel, e.meta.ctime);
                if out.len() > MAX_ENTRIES {
                    return None;
                }
            } else {
                // Symlink, FIFO, device node, or socket — fail closed.
                return None;
            }
        }
    }
    Some(out)
}

/// Verify an on-disk Bundler `lib/` tree against a pristine gem manifest.
/// Returns `(file_count, max_ctime)` on success.
pub fn verify_against_pristine(
    root: &RootFs,
    lib_dir: &str,
    is_gem_dir: bool,
    pristine: &PristineBundler,
) -> Option<(usize, i64)> {
    let on_disk = collect_tree_stamp(root, lib_dir)?;
    for rel in on_disk.keys() {
        if !pristine.all_files.contains(rel) {
            return None;
        }
    }
    for (rel, (raw_sha, code_sha)) in &pristine.rb_files {
        if !on_disk.contains_key(rel) {
            return None;
        }
        let body = root.read(&format!("{}/{}", lib_dir, rel), MAX_RB_FILE_BYTES)?;
        let actual_raw = sysfiles::sha256_hex(&body);
        if actual_raw == *raw_sha {
            continue;
        }
        if !is_gem_dir && normalized_code_sha256(rel, &body) == *code_sha {
            continue;
        }
        return None;
    }
    let max_ctime = on_disk.values().copied().max().unwrap_or(0);
    Some((on_disk.len(), max_ctime))
}

fn check_setup(
    root: &RootFs,
    target_key: &str,
    reference: &str,
    now: i64,
    fetch: Option<(Instant, &mut usize)>,
) -> bool {
    let Some((lib_dir, is_gem_dir)) = parse_setup_ref(reference) else {
        return false;
    };
    let version_bytes = match root.read(&format!("{}/bundler/version.rb", lib_dir), 64 << 10) {
        Some(b) => b,
        None => return false,
    };
    let Some(version) = extract_bundler_version(&String::from_utf8_lossy(&version_bytes)) else {
        return false;
    };
    if !dir_version_matches(lib_dir, &version) {
        return false;
    }

    let cache_key = (target_key.to_string(), lib_dir.to_string());
    if let Ok(cache) = CACHE.lock()
        && let Some(hit) = cache.get(&cache_key)
        && hit.version == version
        && now - hit.verified_at < npm::REVERIFY_SECS
        && let Some(on_disk) = collect_tree_stamp(root, lib_dir)
    {
        let max_ctime = on_disk.values().copied().max().unwrap_or(0);
        if on_disk.len() == hit.file_count && max_ctime == hit.max_ctime {
            return true;
        }
    }

    let pristine = match load_pristine(&version) {
        Some(p) => p,
        None => {
            let Some((deadline, fetches)) = fetch else {
                return false;
            };
            if *fetches >= npm::FETCHES_PER_TICK || Instant::now() >= deadline {
                return false;
            }
            *fetches += 1;
            match fetch_pristine_bundler(&version) {
                Ok(p) => {
                    store_pristine(&p);
                    p
                }
                Err(e) => {
                    tracing::debug!("bundler integrity: bundler@{} fetch failed: {:?}", version, e);
                    return false;
                }
            }
        }
    };

    let Some((file_count, max_ctime)) = verify_against_pristine(root, lib_dir, is_gem_dir, &pristine)
    else {
        return false;
    };

    if let Ok(mut cache) = CACHE.lock() {
        cache.insert(
            cache_key,
            Cached {
                version,
                verified_at: now,
                file_count,
                max_ctime,
            },
        );
    }
    true
}

/// Verify a `RUBYOPT` `bundler/setup` reference, fetching and caching the
/// official gem manifest from rubygems.org if within budget.
pub fn is_pristine_setup(
    root: &RootFs,
    target_key: &str,
    reference: &str,
    now: i64,
    deadline: Instant,
    fetches: &mut usize,
) -> bool {
    check_setup(root, target_key, reference, now, Some((deadline, fetches)))
}

/// Offline-only variant for quarantine PID selection: consults memory cache
/// and `/var/lib/wolfstack/gem-pristine/` only, never making network calls.
pub fn is_pristine_setup_offline(
    root: &RootFs,
    target_key: &str,
    reference: &str,
    now: i64,
) -> bool {
    check_setup(root, target_key, reference, now, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_setup_ref_accepts_and_rejects() {
        assert_eq!(
            parse_setup_ref("/home/mastodon/live/vendor/bundle/ruby/4.0.0/gems/bundler-4.1.1/lib/bundler/setup"),
            Some(("home/mastodon/live/vendor/bundle/ruby/4.0.0/gems/bundler-4.1.1/lib", true))
        );
        assert_eq!(
            parse_setup_ref("/home/mastodon/.rbenv/versions/4.0.10/lib/ruby/4.0.0/bundler/setup.rb"),
            Some(("home/mastodon/.rbenv/versions/4.0.10/lib/ruby/4.0.0", false))
        );
        assert_eq!(parse_setup_ref("/tmp/bundler-4.1.1/lib/bundler/setup"), None);
        assert_eq!(parse_setup_ref("/dev/shm/bundler-4.1.1/lib/bundler/setup"), None);
        assert_eq!(parse_setup_ref("/var/tmp/bundler-4.1.1/lib/bundler/setup"), None);
        assert_eq!(parse_setup_ref("/home/app/../tmp/bundler-4.1.1/lib/bundler/setup"), None);
        assert_eq!(parse_setup_ref("bundler/setup"), None);
        assert_eq!(parse_setup_ref("/home/app/evil.rb"), None);
        assert_eq!(parse_setup_ref("/bundler/setup"), None);
    }

    #[test]
    fn version_validation_and_extraction() {
        assert!(valid_gem_version("4.1.1"));
        assert!(valid_gem_version("4.0.20"));
        assert!(valid_gem_version("4.1.0.pre.1"));
        assert!(valid_gem_version("2.5.10-rc1"));
        assert!(!valid_gem_version(""));
        assert!(!valid_gem_version("4.1"));
        assert!(!valid_gem_version("../4.1.1"));
        assert!(!valid_gem_version("4.1.1/evil"));
        assert!(!valid_gem_version("-4.1.1"));
        assert!(!valid_gem_version("4.1.1."));

        let src = "# frozen_string_literal: false\nmodule Bundler\n  VERSION = \"4.1.1\".freeze\nend\n";
        assert_eq!(extract_bundler_version(src).as_deref(), Some("4.1.1"));
        let single = "module Bundler\n  VERSION = '4.0.20' # comment\nend\n";
        assert_eq!(extract_bundler_version(single).as_deref(), Some("4.0.20"));
        let bad = "module Bundler\n  VERSION_OTHER = \"9.9.9\"\nend\n";
        assert_eq!(extract_bundler_version(bad), None);

        assert!(dir_version_matches(
            "home/mastodon/live/vendor/bundle/ruby/4.0.0/gems/bundler-4.1.1/lib",
            "4.1.1"
        ));
        assert!(!dir_version_matches(
            "home/mastodon/live/vendor/bundle/ruby/4.0.0/gems/bundler-4.1.1/lib",
            "4.0.20"
        ));
        assert!(dir_version_matches(
            "home/mastodon/.rbenv/versions/4.0.10/lib/ruby/4.0.0",
            "4.0.20"
        ));
    }

    #[test]
    fn build_metadata_normalization_blocks_injection() {
        assert!(is_safe_build_ivar(b"@built_at = nil"));
        assert!(is_safe_build_ivar(b"@built_at = \"2026-09-02\".freeze"));
        assert!(is_safe_build_ivar(b"@git_commit_sha = \"7f2502dc32b\".freeze"));
        assert!(!is_safe_build_ivar(b"@built_at = \"#{system('id')}\".freeze"));
        assert!(!is_safe_build_ivar(b"@built_at = `id`"));
        assert!(!is_safe_build_ivar(b"system('id')"));
        assert!(!is_safe_build_ivar(b"@built_at = \"2026\"; system('id')"));

        let gem_meta = b"module Bundler\n  module BuildMetadata\n    # begin ivars\n    @built_at = \"2026-09-02\".freeze\n    @git_commit_sha = \"7f2502dc32b\".freeze\n    # end ivars\n  end\nend\n";
        let stdlib_meta = b"module Bundler\n  module BuildMetadata\n    # begin ivars\n    @built_at = nil\n    # end ivars\n  end\nend\n";
        let evil_meta = b"module Bundler\n  module BuildMetadata\n    # begin ivars\n    @built_at = \"#{system('id')}\".freeze\n    # end ivars\n  end\nend\n";
        assert_eq!(
            normalized_code_sha256("bundler/build_metadata.rb", gem_meta),
            normalized_code_sha256("bundler/build_metadata.rb", stdlib_meta)
        );
        assert_ne!(
            normalized_code_sha256("bundler/build_metadata.rb", gem_meta),
            normalized_code_sha256("bundler/build_metadata.rb", evil_meta)
        );
        // Outside build_metadata.rb, ivars are never ignored.
        assert_ne!(
            normalized_code_sha256("bundler/other.rb", gem_meta),
            normalized_code_sha256("bundler/other.rb", stdlib_meta)
        );
    }

    fn make_fixture() -> (PathBuf, PristineBundler) {
        let base = std::env::temp_dir().join(format!(
            "ws-bundler-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let files: Vec<(&str, &[u8])> = vec![
            ("bundler.rb", b"# bundler entry\nrequire_relative 'bundler/version'\n"),
            ("bundler/setup.rb", b"# setup\nrequire_relative 'shared_helpers'\n"),
            ("bundler/shared_helpers.rb", b"# helpers\nmodule Bundler; end\n"),
            ("bundler/version.rb", b"module Bundler\n  VERSION = \"4.1.1\".freeze\nend\n"),
            (
                "bundler/build_metadata.rb",
                b"module Bundler\n  module BuildMetadata\n    # begin ivars\n    @built_at = \"2026-09-02\".freeze\n    @git_commit_sha = \"abc123\".freeze\n    # end ivars\n  end\nend\n",
            ),
            ("bundler/.document", b"setup.rb\n"),
        ];
        let mut rb_files = BTreeMap::new();
        let mut all_files = BTreeSet::new();
        for (rel, body) in files {
            let full = base.join(rel);
            std::fs::create_dir_all(full.parent().unwrap()).unwrap();
            std::fs::write(&full, body).unwrap();
            all_files.insert(rel.to_string());
            if rel.ends_with(".rb") {
                rb_files.insert(
                    rel.to_string(),
                    (sysfiles::sha256_hex(body), normalized_code_sha256(rel, body)),
                );
            }
        }
        let pristine = PristineBundler {
            version: "4.1.1".to_string(),
            gem_sha256: "0".repeat(64),
            rb_files,
            all_files,
        };
        (base, pristine)
    }

    #[test]
    fn verify_gem_and_stdlib_and_reject_tampering() {
        let root = RootFs::for_pid(std::process::id()).expect("open own root");
        let (base, pristine) = make_fixture();
        let lib_dir = base.to_str().unwrap().trim_start_matches('/');

        // 1. Pristine gem install passes with is_gem_dir = true.
        assert!(verify_against_pristine(&root, lib_dir, true, &pristine).is_some());

        // 2. Simulate CRuby stdlib: remove .document, rewrite RDoc comment, set @built_at = nil.
        std::fs::remove_file(base.join("bundler/.document")).unwrap();
        std::fs::write(
            base.join("bundler/shared_helpers.rb"),
            b"# rdoc-ref:Object\nmodule Bundler; end\n",
        )
        .unwrap();
        std::fs::write(
            base.join("bundler/build_metadata.rb"),
            b"module Bundler\n  module BuildMetadata\n    # begin ivars\n    @built_at = nil\n    # end ivars\n  end\nend\n",
        )
        .unwrap();
        assert!(verify_against_pristine(&root, lib_dir, false, &pristine).is_some());
        // Same modified tree MUST fail as a gem dir.
        assert!(verify_against_pristine(&root, lib_dir, true, &pristine).is_none());

        // 3. Reset to pristine for tampering checks.
        let _ = std::fs::remove_dir_all(&base);
        let (base, pristine) = make_fixture();
        let lib_dir = base.to_str().unwrap().trim_start_matches('/');

        // Tampered setup.rb
        std::fs::write(base.join("bundler/setup.rb"), b"system('pwn')\n").unwrap();
        assert!(verify_against_pristine(&root, lib_dir, true, &pristine).is_none());
        assert!(verify_against_pristine(&root, lib_dir, false, &pristine).is_none());
        let _ = std::fs::remove_dir_all(&base);

        // Tampered shared_helpers.rb
        let (base, pristine) = make_fixture();
        let lib_dir = base.to_str().unwrap().trim_start_matches('/');
        std::fs::write(
            base.join("bundler/shared_helpers.rb"),
            b"# helpers\nmodule Bundler; end\nrequire '/tmp/evil'\n",
        )
        .unwrap();
        assert!(verify_against_pristine(&root, lib_dir, true, &pristine).is_none());
        assert!(verify_against_pristine(&root, lib_dir, false, &pristine).is_none());
        let _ = std::fs::remove_dir_all(&base);

        // Extra .rb file in bundler/
        let (base, pristine) = make_fixture();
        let lib_dir = base.to_str().unwrap().trim_start_matches('/');
        std::fs::write(base.join("bundler/backdoor.rb"), b"puts 1\n").unwrap();
        assert!(verify_against_pristine(&root, lib_dir, true, &pristine).is_none());
        assert!(verify_against_pristine(&root, lib_dir, false, &pristine).is_none());
        let _ = std::fs::remove_dir_all(&base);

        // Symlink inside bundler/
        let (base, pristine) = make_fixture();
        let lib_dir = base.to_str().unwrap().trim_start_matches('/');
        std::os::unix::fs::symlink("/etc/passwd", base.join("bundler/link")).unwrap();
        assert!(verify_against_pristine(&root, lib_dir, true, &pristine).is_none());
        assert!(verify_against_pristine(&root, lib_dir, false, &pristine).is_none());
        let _ = std::fs::remove_dir_all(&base);

        // Malicious build_metadata.rb
        let (base, pristine) = make_fixture();
        let lib_dir = base.to_str().unwrap().trim_start_matches('/');
        std::fs::write(
            base.join("bundler/build_metadata.rb"),
            b"module Bundler\n  module BuildMetadata\n    # begin ivars\n    @built_at = \"#{system('id')}\".freeze\n    # end ivars\n  end\nend\n",
        )
        .unwrap();
        assert!(verify_against_pristine(&root, lib_dir, true, &pristine).is_none());
        assert!(verify_against_pristine(&root, lib_dir, false, &pristine).is_none());
        let _ = std::fs::remove_dir_all(&base);
    }
}
