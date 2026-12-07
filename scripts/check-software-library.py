#!/usr/bin/env python3
"""
Verify WolfStack's software library (WolfHost installers + AppStore catalog)
distributes current, non-EOL software versions and valid download URLs.

Exit status:
  0 — all checks passed (OK)
  1 — one or more items are OUTDATED, EOL, BROKEN (HTTP != 200), or UNTRACKED

Intended for local verification and weekly GitHub Actions CI
(.github/workflows/software-library-check.yml).
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import sys
import time
import unittest
import urllib.error
import urllib.request

REPO_ROOT = Path(__file__).resolve().parent.parent
WOLFHOST_APPS_RS = REPO_ROOT / "src/wolfhost/provisioning/apps.rs"
APPSTORE_MOD_RS = REPO_ROOT / "src/appstore/mod.rs"

USER_AGENT = "wolfstack-software-library-check/1.0"
NODE_LTS_MAX_AGE_DAYS = 180
DOCKER_TAG_MAX_AGE_DAYS = 90

# AppStore DB sidecars pinned intentionally to match specific app schemas/vectors;
# checked via manifest existence rather than latest major/patch bump.
ALLOWLISTED_PATCH_IMAGES = {
    "tensorchord/pgvecto-rs:pg16-v0.2.1",
}


@dataclass
class CheckResult:
    category: str
    item: str
    current: str
    upstream: str
    status: str  # "OK" | "OUTDATED" | "BROKEN" | "UNTRACKED"
    detail: str = ""


def strip_cfg_test(rust_src: str) -> str:
    """Return Rust source before `#[cfg(test)]` so test fixtures are excluded."""
    idx = rust_src.find("#[cfg(test)]")
    return rust_src[:idx] if idx != -1 else rust_src


def parse_semver(ver: str) -> tuple[int, ...]:
    """Parse dotted/hyphenated numeric release strings into comparable tuples."""
    nums = [int(p) for p in re.findall(r"\d+", ver)]
    return tuple(nums)


def version_lt(a: str, b: str) -> bool:
    """Return True if version `a` is strictly older than `b`."""
    pa, pb = parse_semver(a), parse_semver(b)
    n = max(len(pa), len(pb))
    return pa + (0,) * (n - len(pa)) < pb + (0,) * (n - len(pb))


def extract_rust_const(src: str, name: str) -> str:
    m = re.search(rf'\bconst\s+{re.escape(name)}\s*:\s*&str\s*=\s*"([^"]+)"', src)
    if not m:
        raise ValueError(f"Could not find Rust const {name}")
    return m.group(1)


def extract_appstore_image(src: str, manifest_id: str) -> str:
    """Extract top-level DockerTarget `image:` for `id: \"<manifest_id>\"`."""
    pat = re.compile(
        rf'id:\s*"{re.escape(manifest_id)}"\.into\(\).*?docker:\s*Some\(DockerTarget\s*\{{[^}}]*?\bimage:\s*"([^"]+)"',
        re.DOTALL,
    )
    m = pat.search(src)
    if not m:
        raise ValueError(f"Could not find DockerTarget image for appstore id={manifest_id}")
    return m.group(1)


def extract_all_appstore_images(src: str) -> list[str]:
    return sorted(set(re.findall(r'image:\s*"([^"]+)"', src)))


def extract_all_iso_urls(src: str) -> list[str]:
    return re.findall(r'iso_url:\s*"([^"]+)"', src)


def extract_go_versions(src: str) -> list[str]:
    return sorted(set(re.findall(r"https://go\.dev/dl/go([0-9]+\.[0-9]+(?:\.[0-9]+)?)\.linux-", src)))


def extract_nodesource_majors(apps_src: str, appstore_src: str) -> set[str]:
    majors = set()
    m = re.search(r'\bconst\s+NODESOURCE_MAJOR\s*:\s*&str\s*=\s*"(\d+)"', apps_src)
    if m:
        majors.add(m.group(1))
    for text in (apps_src, appstore_src):
        majors.update(re.findall(r"https://deb\.nodesource\.com/setup_(\d+)\.x", text))
    return majors


def find_untracked_github_release_urls(src: str) -> list[str]:
    """Find hardcoded `github.com/owner/repo/releases/download/<literal>/...` URLs."""
    pattern = re.compile(r"https://github\.com/[^/\s\"']+/[^/\s\"']+/releases/download/([^/\s\"']+)/[^\s\"']*")
    bad = []
    for m in pattern.finditer(src):
        tag = m.group(1)
        if tag.startswith("$") or tag.startswith("{"):
            continue
        bad.append(m.group(0))
    return sorted(set(bad))


def pick_latest_link(html: str, regex: str) -> str | None:
    matches = sorted(set(re.findall(regex, html)), key=parse_semver)
    return matches[-1] if matches else None


def is_clean_semver(tag: str) -> bool:
    return bool(re.fullmatch(r"v?\d+(?:\.\d+)+", tag))


def http_request(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    timeout: int = 20,
    retries: int = 3,
) -> tuple[int, bytes, dict[str, str], str]:
    req_headers = {"User-Agent": USER_AGENT}
    if headers:
        req_headers.update(headers)
    if "api.github.com" in url:
        tok = os.environ.get("GITHUB_TOKEN", "").strip()
        if tok and "Authorization" not in req_headers:
            req_headers["Authorization"] = f"Bearer {tok}"

    last_err: Exception | None = None
    for attempt in range(1, retries + 1):
        try:
            req = urllib.request.Request(url, method=method, headers=req_headers)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                body = b"" if method == "HEAD" else resp.read()
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
                return resp.status, body, hdrs, resp.geturl()
        except urllib.error.HTTPError as e:
            if e.code >= 500 and attempt < retries:
                time.sleep(attempt)
                last_err = e
                continue
            hdrs = {k.lower(): v for k, v in e.headers.items()} if e.headers else {}
            return e.code, b"", hdrs, url
        except Exception as e:
            last_err = e
            if attempt < retries:
                time.sleep(attempt)
                continue
    raise RuntimeError(f"Request failed for {url}: {last_err}")


def fetch_json(url: str) -> object:
    status, body, _, _ = http_request(url)
    if status != 200:
        raise RuntimeError(f"GET {url} returned HTTP {status}")
    return json.loads(body.decode("utf-8"))


def fetch_text(url: str) -> str:
    status, body, _, _ = http_request(url)
    if status != 200:
        raise RuntimeError(f"GET {url} returned HTTP {status}")
    return body.decode("utf-8", errors="replace")


def head_status(url: str) -> tuple[int | str, str]:
    try:
        status, _, _, final_url = http_request(url, method="HEAD")
        if status == 405:
            status, _, _, final_url = http_request(
                url, method="GET", headers={"Range": "bytes=0-0"}
            )
        return status, final_url
    except Exception as e:
        return f"ERR ({e})", url


def check_url(category: str, item: str, url: str) -> CheckResult:
    st, final = head_status(url)
    if st in (200, 206):
        detail = f"-> {final}" if final != url else ""
        return CheckResult(category, item, url, url, "OK", detail)
    return CheckResult(category, item, url, url, "BROKEN", f"HTTP {st}")


def check_registry_manifest(host: str, repo: str, tag: str) -> int | str:
    url = f"https://{host}/v2/{repo}/manifests/{tag}"
    accept = (
        "application/vnd.docker.distribution.manifest.list.v2+json, "
        "application/vnd.oci.image.index.v1+json, "
        "application/vnd.docker.distribution.manifest.v2+json"
    )
    status, _, hdrs, _ = http_request(url, headers={"Accept": accept})
    if status == 401:
        auth_hdr = hdrs.get("www-authenticate", "")
        realm = re.search(r'realm="([^"]+)"', auth_hdr)
        service = re.search(r'service="([^"]+)"', auth_hdr)
        scope = re.search(r'scope="([^"]+)"', auth_hdr)
        if not realm:
            return 401
        params = []
        if service:
            params.append(f"service={service.group(1)}")
        if scope:
            params.append(f"scope={scope.group(1)}")
        token_url = realm.group(1) + ("?" + "&".join(params) if params else "")
        tok_data = fetch_json(token_url)
        tok = tok_data.get("token") if isinstance(tok_data, dict) else None
        if not tok:
            return 401
        status, _, _, _ = http_request(
            url, headers={"Accept": accept, "Authorization": f"Bearer {tok}"}
        )
    return status


def check_github_release_app(
    results: list[CheckResult],
    *,
    item: str,
    current: str,
    repo: str,
    asset_template: str,
    major_filter: str | None = None,
) -> None:
    releases = fetch_json(f"https://api.github.com/repos/{repo}/releases?per_page=30")
    assert isinstance(releases, list)
    latest_ver = None
    for rel in releases:
        if rel.get("draft") or rel.get("prerelease"):
            continue
        tag = rel.get("tag_name", "").lstrip("v")
        if not is_clean_semver(tag):
            continue
        if major_filter and not tag.startswith(f"{major_filter}."):
            continue
        expected_asset = asset_template.format(ver=tag)
        asset_names = {a.get("name") for a in rel.get("assets", [])}
        if expected_asset in asset_names:
            latest_ver = tag
            break

    if not latest_ver:
        results.append(
            CheckResult("WolfHost", item, current, "unknown", "BROKEN", "No matching upstream release asset found")
        )
        return

    current_url = f"https://github.com/{repo}/releases/download/{current}/{asset_template.format(ver=current)}"
    st, _ = head_status(current_url)
    if st not in (200, 206):
        results.append(
            CheckResult("WolfHost", item, current, latest_ver, "BROKEN", f"{current_url} returned {st}")
        )
        return

    if version_lt(current, latest_ver):
        results.append(
            CheckResult("WolfHost", item, current, latest_ver, "OUTDATED", "Newer release available on GitHub")
        )
    else:
        results.append(CheckResult("WolfHost", item, current, latest_ver, "OK", current_url))


def check_wolfhost(apps_src: str) -> list[CheckResult]:
    results: list[CheckResult] = []

    untracked = find_untracked_github_release_urls(apps_src)
    for u in untracked:
        results.append(
            CheckResult("WolfHost", "hardcoded GitHub release URL", u, "const/dynamic", "UNTRACKED")
        )

    rc_ver = extract_rust_const(apps_src, "ROUNDCUBE_VERSION")
    check_github_release_app(
        results,
        item="Roundcube",
        current=rc_ver,
        repo="roundcube/roundcubemail",
        asset_template="roundcubemail-{ver}-complete.tar.gz",
    )

    ps_ver = extract_rust_const(apps_src, "PRESTASHOP_VERSION")
    check_github_release_app(
        results,
        item="PrestaShop",
        current=ps_ver,
        repo="PrestaShop/PrestaShop",
        asset_template="prestashop_{ver}.zip",
    )

    j6_ver = extract_rust_const(apps_src, "JOOMLA_6_VERSION")
    check_github_release_app(
        results,
        item="Joomla (PHP >= 8.3)",
        current=j6_ver,
        repo="joomla/joomla-cms",
        asset_template="Joomla_{ver}-Stable-Full_Package.tar.gz",
    )

    j5_ver = extract_rust_const(apps_src, "JOOMLA_5_VERSION")
    check_github_release_app(
        results,
        item="Joomla 5 (PHP < 8.3 fallback)",
        current=j5_ver,
        repo="joomla/joomla-cms",
        asset_template="Joomla_{ver}-Stable-Full_Package.tar.gz",
        major_filter="5",
    )

    rolling_urls = [
        ("WordPress", "https://wordpress.org/latest.tar.gz"),
        ("Drupal", "https://www.drupal.org/download-latest/tar.gz"),
        ("Nextcloud", "https://download.nextcloud.com/server/releases/latest.tar.bz2"),
        ("phpMyAdmin", "https://www.phpmyadmin.net/downloads/phpMyAdmin-latest-all-languages.tar.gz"),
        ("Matomo", "https://builds.matomo.org/matomo-latest.tar.gz"),
        ("Adminer", "https://www.adminer.org/latest.php"),
        ("File Browser", "https://raw.githubusercontent.com/filebrowser/get/master/get.sh"),
        ("Composer installer", "https://getcomposer.org/installer"),
    ]
    for name, url in rolling_urls:
        results.append(check_url("WolfHost (rolling)", name, url))

    return results


def check_nodesource(apps_src: str, appstore_src: str) -> list[CheckResult]:
    results: list[CheckResult] = []
    majors = sorted(extract_nodesource_majors(apps_src, appstore_src), key=int)
    node_index = fetch_json("https://nodejs.org/dist/index.json")
    assert isinstance(node_index, list)

    now = datetime.now(timezone.utc)
    active_lts_majors: set[str] = set()
    latest_lts_by_major: dict[str, str] = {}
    for entry in node_index:
        if not entry.get("lts"):
            continue
        ver = entry["version"].lstrip("v")
        major = ver.split(".")[0]
        if major in latest_lts_by_major:
            continue
        dt = datetime.strptime(entry["date"], "%Y-%m-%d").replace(tzinfo=timezone.utc)
        latest_lts_by_major[major] = f"{ver} ({entry['lts']}, {entry['date']})"
        if (now - dt).days <= NODE_LTS_MAX_AGE_DAYS:
            active_lts_majors.add(major)

    active_list = ", ".join(sorted(active_lts_majors, key=int))
    for major in majors:
        url = f"https://deb.nodesource.com/setup_{major}.x"
        st, _ = head_status(url)
        if st != 200:
            results.append(CheckResult("Runtime", f"NodeSource {major}.x", url, f"LTS [{active_list}]", "BROKEN", f"HTTP {st}"))
        elif major not in active_lts_majors:
            results.append(
                CheckResult(
                    "Runtime",
                    f"NodeSource {major}.x",
                    f"v{major}",
                    f"Active LTS: {active_list}",
                    "OUTDATED",
                    f"Node {major} has no LTS release in last {NODE_LTS_MAX_AGE_DAYS}d",
                )
            )
        else:
            results.append(
                CheckResult("Runtime", f"NodeSource {major}.x", f"v{major}", latest_lts_by_major.get(major, major), "OK", url)
            )
    return results


def check_appstore_toolchains_and_scripts(appstore_src: str) -> list[CheckResult]:
    results: list[CheckResult] = []

    for u in find_untracked_github_release_urls(appstore_src):
        results.append(
            CheckResult("AppStore", "hardcoded GitHub release URL", u, "latest/download", "UNTRACKED")
        )

    go_versions = extract_go_versions(appstore_src)
    go_releases = fetch_json("https://go.dev/dl/?mode=json")
    assert isinstance(go_releases, list) and go_releases
    latest_go = go_releases[0]["version"].removeprefix("go")
    for gv in go_versions:
        bad_arch = []
        for arch in ("amd64", "arm64"):
            st, _ = head_status(f"https://go.dev/dl/go{gv}.linux-{arch}.tar.gz")
            if st != 200:
                bad_arch.append(f"{arch}:{st}")
        if bad_arch:
            results.append(CheckResult("AppStore", "Go toolchain", gv, latest_go, "BROKEN", ", ".join(bad_arch)))
        elif version_lt(gv, latest_go):
            results.append(CheckResult("AppStore", "Go toolchain", gv, latest_go, "OUTDATED"))
        else:
            results.append(CheckResult("AppStore", "Go toolchain", gv, latest_go, "OK"))

    rolling_urls = [
        ("WordPress (LXC/BareMetal)", "https://wordpress.org/latest.tar.gz"),
        ("Zitadel amd64", "https://github.com/zitadel/zitadel/releases/latest/download/zitadel-linux-amd64.tar.gz"),
        ("Zitadel arm64", "https://github.com/zitadel/zitadel/releases/latest/download/zitadel-linux-arm64.tar.gz"),
        ("k3s install.sh", "https://get.k3s.io"),
        ("Netdata kickstart.sh", "https://get.netdata.cloud/kickstart.sh"),
        ("Ollama install.sh", "https://ollama.com/install.sh"),
        (".NET install.sh", "https://dot.net/v1/dotnet-install.sh"),
        ("CrowdSec repo setup", "https://install.crowdsec.net"),
    ]
    for name, url in rolling_urls:
        results.append(check_url("AppStore (rolling)", name, url))

    return results


def parse_dockerhub_tag_meta(repo: str, tag: str) -> tuple[bool, datetime | None, list[str]]:
    url = f"https://hub.docker.com/v2/repositories/{repo}/tags/{tag}"
    st, body, _, _ = http_request(url)
    exists = False
    last_updated: datetime | None = None
    if st == 200:
        d = json.loads(body.decode("utf-8"))
        exists = d.get("tag_status") == "active"
        lu = d.get("last_updated")
        if lu:
            last_updated = datetime.fromisoformat(lu.replace("Z", "+00:00"))

    list_d = fetch_json(f"https://hub.docker.com/v2/repositories/{repo}/tags?page_size=50")
    assert isinstance(list_d, dict)
    tags = [t["name"] for t in list_d.get("results", [])]
    return exists, last_updated, tags


def check_appstore_docker_images(appstore_src: str) -> list[CheckResult]:
    results: list[CheckResult] = []
    now = datetime.now(timezone.utc)

    # 1. Detect any unexpected X.Y.Z patch-pinned image
    es_img = extract_appstore_image(appstore_src, "elasticsearch")
    for img in extract_all_appstore_images(appstore_src):
        if ":" not in img:
            continue
        tag = img.rsplit(":", 1)[1]
        if re.search(r"\d+\.\d+\.\d+", tag) and img != es_img and img not in ALLOWLISTED_PATCH_IMAGES:
            results.append(
                CheckResult("Docker", "Unexpected patch-pinned image", img, "major/rolling tag", "UNTRACKED")
            )

    # 2. Elasticsearch vs elastic/elasticsearch GitHub latest + registry manifest
    es_tag = es_img.rsplit(":", 1)[1]
    es_rel = fetch_json("https://api.github.com/repos/elastic/elasticsearch/releases/latest")
    assert isinstance(es_rel, dict)
    es_latest = str(es_rel["tag_name"]).lstrip("v")
    es_reg_st = check_registry_manifest("docker.elastic.co", "elasticsearch/elasticsearch", es_tag)
    if es_reg_st != 200:
        results.append(CheckResult("Docker", "elasticsearch", es_img, es_latest, "BROKEN", f"Registry HTTP {es_reg_st}"))
    elif version_lt(es_tag, es_latest):
        results.append(CheckResult("Docker", "elasticsearch", es_tag, es_latest, "OUTDATED"))
    else:
        results.append(CheckResult("Docker", "elasticsearch", es_tag, es_latest, "OK"))

    # 3. Tracked standalone major-pinned Docker Hub images
    # require_exact_max_major=True catches new major releases (e.g. ghost 7, odoo 21, traefik v4, rabbitmq 5);
    # mongo 8 is active LTS while 9 is latest, so we verify active tag + recent rebuild (< 90d).
    tracked = [
        ("ghost", "library/ghost", r"^(\d+)-alpine$", True),
        ("odoo", "library/odoo", r"^(\d+)$", True),
        ("rabbitmq", "library/rabbitmq", r"^(\d+)-management$", True),
        ("traefik", "library/traefik", r"^v(\d+)$", True),
        ("mongodb", "library/mongo", r"^(\d+)$", False),
    ]
    for app_id, repo, major_pat, require_max in tracked:
        img = extract_appstore_image(appstore_src, app_id)
        tag = img.rsplit(":", 1)[1]
        exists, last_updated, recent_tags = parse_dockerhub_tag_meta(repo, tag)
        max_majors = []
        for t in recent_tags:
            m = re.match(major_pat, t)
            if m:
                max_majors.append(int(m.group(1)))
        max_major = max(max_majors) if max_majors else None
        cur_m = re.match(major_pat, tag)
        cur_major = int(cur_m.group(1)) if cur_m else None

        if not exists:
            results.append(CheckResult("Docker", app_id, img, str(max_major or "latest"), "BROKEN", "Tag missing/inactive on Docker Hub"))
            continue
        age_days = (now - last_updated).days if last_updated else 9999
        if age_days > DOCKER_TAG_MAX_AGE_DAYS:
            results.append(
                CheckResult("Docker", app_id, img, f"major {max_major}", "OUTDATED", f"Tag not rebuilt for {age_days} days (likely EOL)")
            )
            continue
        if require_max and max_major is not None and (cur_major is None or cur_major < max_major):
            results.append(
                CheckResult("Docker", app_id, img, f"major {max_major}", "OUTDATED", "Newer major tag published on Docker Hub")
            )
            continue
        results.append(
            CheckResult("Docker", app_id, img, f"active (updated {age_days}d ago)", "OK")
        )

    return results


def latest_iso_compare(
    results: list[CheckResult],
    *,
    name: str,
    url: str,
    current_ver: str,
    latest_ver: str | None,
) -> None:
    st, _ = head_status(url)
    if st not in (200, 206):
        results.append(CheckResult("VM ISO", name, current_ver, latest_ver or "unknown", "BROKEN", f"{url} -> HTTP {st}"))
    elif latest_ver and version_lt(current_ver, latest_ver):
        results.append(CheckResult("VM ISO", name, current_ver, latest_ver, "OUTDATED", url))
    else:
        results.append(CheckResult("VM ISO", name, current_ver, latest_ver or current_ver, "OK"))


def check_appstore_isos(appstore_src: str) -> list[CheckResult]:
    results: list[CheckResult] = []
    iso_urls = extract_all_iso_urls(appstore_src)

    # Fetch shared upstream directory listings once
    proxmox_html = fetch_text("https://enterprise.proxmox.com/iso/")
    opnsense_root = fetch_text("https://pkg.opnsense.org/releases/")
    harvester_latest = str(
        fetch_json("https://api.github.com/repos/harvester/harvester/releases/latest")["tag_name"]
    ).lstrip("v")
    truenas_html = fetch_text("https://download.sys.truenas.net/")
    truenas_isos = [
        x
        for x in sorted(set(re.findall(r'TrueNAS-SCALE-[^"<>]+?/([0-9.]+)/TrueNAS-SCALE-\1\.iso', truenas_html)), key=parse_semver)
    ]
    ubuntu_root = fetch_text("https://releases.ubuntu.com/")
    even_lts_dirs = sorted(
        {d for d in re.findall(r'href="(\d+\.\d+)/"', ubuntu_root) if d.endswith(".04") and int(d.split(".")[0]) % 2 == 0},
        key=parse_semver,
    )
    kubuntu_root = fetch_text("https://cdimage.ubuntu.com/kubuntu/releases/")
    kubuntu_lts_dirs = sorted(
        {d for d in re.findall(r'href="(\d+\.\d+)/"', kubuntu_root) if d.endswith(".04") and int(d.split(".")[0]) % 2 == 0},
        key=parse_semver,
    )
    debian_cd_html = fetch_text("https://cdimage.debian.org/debian-cd/current/amd64/iso-cd/")
    debian_live_html = fetch_text("https://cdimage.debian.org/debian-cd/current-live/amd64/iso-hybrid/")
    fedora_root = fetch_text("https://download.fedoraproject.org/pub/fedora/linux/releases/")
    fedora_dirs = sorted(set(re.findall(r'href="(\d+)/"', fedora_root)), key=int, reverse=True)
    alpine_html = fetch_text("https://dl-cdn.alpinelinux.org/alpine/latest-stable/releases/x86_64/")
    mint_root = fetch_text("https://mirrors.edge.kernel.org/linuxmint/stable/")
    endeavour_html = fetch_text("https://mirror.alpix.eu/endeavouros/iso/")
    cachyos_root = fetch_text("https://mirror.cachyos.org/ISO/desktop/")
    rocky_root = fetch_text("https://download.rockylinux.org/pub/rocky/")
    alma_root = fetch_text("https://repo.almalinux.org/almalinux/")

    for url in iso_urls:
        if "proxmox-backup-server_" in url:
            cur = re.search(r"proxmox-backup-server_([0-9.-]+)\.iso", url).group(1)
            latest = pick_latest_link(proxmox_html, r"proxmox-backup-server_([0-9.-]+)\.iso")
            latest_iso_compare(results, name="Proxmox Backup Server", url=url, current_ver=cur, latest_ver=latest)
        elif "proxmox-ve_" in url:
            cur = re.search(r"proxmox-ve_([0-9.-]+)\.iso", url).group(1)
            latest = pick_latest_link(proxmox_html, r"proxmox-ve_([0-9.-]+)\.iso")
            latest_iso_compare(results, name="Proxmox VE", url=url, current_ver=cur, latest_ver=latest)
        elif "OPNsense-" in url:
            cur = re.search(r"OPNsense-([0-9.]+)-dvd", url).group(1)
            latest_dir = pick_latest_link(opnsense_root, r'href="([0-9]+\.[0-9]+(?:\.[0-9]+)?)/"')
            latest = latest_dir
            if latest_dir:
                dir_html = fetch_text(f"https://pkg.opnsense.org/releases/{latest_dir}/")
                m_ver = pick_latest_link(dir_html, r"OPNsense-([0-9.]+)-dvd-amd64\.iso\.bz2")
                if m_ver:
                    latest = m_ver
            latest_iso_compare(results, name="OPNsense", url=url, current_ver=cur, latest_ver=latest)
        elif "harvester-" in url:
            cur = re.search(r"harvester-v([0-9.]+)-amd64\.iso", url).group(1)
            latest_iso_compare(results, name="Harvester", url=url, current_ver=cur, latest_ver=harvester_latest)
        elif "TrueNAS-SCALE-" in url:
            cur = re.search(r"TrueNAS-SCALE-([0-9.]+)\.iso", url).group(1)
            latest = truenas_isos[-1] if truenas_isos else None
            latest_iso_compare(results, name="TrueNAS SCALE", url=url, current_ver=cur, latest_ver=latest)
        elif "kubuntu-" in url:
            cur = re.search(r"kubuntu-([0-9.]+)-desktop", url).group(1)
            latest = None
            for d in reversed(kubuntu_lts_dirs):
                st_d, _, _, _ = http_request(f"https://cdimage.ubuntu.com/kubuntu/releases/{d}/release/")
                if st_d == 200:
                    h = fetch_text(f"https://cdimage.ubuntu.com/kubuntu/releases/{d}/release/")
                    cand = pick_latest_link(h, r"kubuntu-([0-9.]+)-desktop-amd64\.iso")
                    if cand:
                        latest = cand
                        break
            latest_iso_compare(results, name="Kubuntu LTS", url=url, current_ver=cur, latest_ver=latest)
        elif "ubuntu-" in url and "-live-server-" in url:
            cur = re.search(r"ubuntu-([0-9.]+)-live-server", url).group(1)
            latest = None
            for d in reversed(even_lts_dirs):
                h = fetch_text(f"https://releases.ubuntu.com/{d}/")
                cand = pick_latest_link(h, r"ubuntu-([0-9.]+)-live-server-amd64\.iso")
                if cand:
                    latest = cand
                    break
            latest_iso_compare(results, name="Ubuntu Server LTS", url=url, current_ver=cur, latest_ver=latest)
        elif "ubuntu-" in url and "-desktop-" in url:
            cur = re.search(r"ubuntu-([0-9.]+)-desktop", url).group(1)
            latest = None
            for d in reversed(even_lts_dirs):
                h = fetch_text(f"https://releases.ubuntu.com/{d}/")
                cand = pick_latest_link(h, r"ubuntu-([0-9.]+)-desktop-amd64\.iso")
                if cand:
                    latest = cand
                    break
            latest_iso_compare(results, name="Ubuntu Desktop LTS", url=url, current_ver=cur, latest_ver=latest)
        elif "debian-" in url and "-netinst.iso" in url:
            cur = re.search(r"debian-([0-9.]+)-amd64-netinst\.iso", url).group(1)
            latest = pick_latest_link(debian_cd_html, r"debian-([0-9.]+)-amd64-netinst\.iso")
            latest_iso_compare(results, name="Debian netinst", url=url, current_ver=cur, latest_ver=latest)
        elif "debian-live-" in url:
            cur = re.search(r"debian-live-([0-9.]+)-amd64-gnome\.iso", url).group(1)
            latest = pick_latest_link(debian_live_html, r"debian-live-([0-9.]+)-amd64-gnome\.iso")
            latest_iso_compare(results, name="Debian live GNOME", url=url, current_ver=cur, latest_ver=latest)
        elif "Rocky-" in url:
            cur = re.search(r"Rocky-(\d+)-latest", url).group(1)
            max_dir = str(max(int(x) for x in re.findall(r'href="(\d+)/"', rocky_root)))
            latest = cur
            if int(max_dir) > int(cur):
                st_r, _ = head_status(f"https://download.rockylinux.org/pub/rocky/{max_dir}/isos/x86_64/Rocky-{max_dir}-latest-x86_64-minimal.iso")
                if st_r == 200:
                    latest = max_dir
            latest_iso_compare(results, name="Rocky Linux", url=url, current_ver=cur, latest_ver=latest)
        elif "AlmaLinux-" in url:
            cur = re.search(r"AlmaLinux-(\d+)-latest", url).group(1)
            max_dir = str(max(int(x) for x in re.findall(r'href="(\d+)/"', alma_root)))
            latest = cur
            if int(max_dir) > int(cur):
                st_a, _ = head_status(f"https://repo.almalinux.org/almalinux/{max_dir}/isos/x86_64/AlmaLinux-{max_dir}-latest-x86_64-minimal.iso")
                if st_a == 200:
                    latest = max_dir
            latest_iso_compare(results, name="AlmaLinux", url=url, current_ver=cur, latest_ver=latest)
        elif "Fedora-Server-" in url:
            cur_m = re.search(r"Fedora-Server-dvd-x86_64-(\d+-[0-9.]+)\.iso", url)
            cur = cur_m.group(1)
            latest = None
            for d in fedora_dirs:
                st_f, body_f, _, _ = http_request(f"https://download.fedoraproject.org/pub/fedora/linux/releases/{d}/Server/x86_64/iso/")
                if st_f == 200:
                    cand = pick_latest_link(body_f.decode("utf-8", errors="replace"), r"Fedora-Server-dvd-x86_64-(\d+-[0-9.]+)\.iso")
                    if cand:
                        latest = cand
                        break
            latest_iso_compare(results, name="Fedora Server", url=url, current_ver=cur, latest_ver=latest)
        elif "Fedora-Workstation-" in url:
            cur_m = re.search(r"Fedora-Workstation-Live-(\d+-[0-9.]+)\.x86_64\.iso", url)
            cur = cur_m.group(1)
            latest = None
            for d in fedora_dirs:
                st_f, body_f, _, _ = http_request(f"https://download.fedoraproject.org/pub/fedora/linux/releases/{d}/Workstation/x86_64/iso/")
                if st_f == 200:
                    cand = pick_latest_link(body_f.decode("utf-8", errors="replace"), r"Fedora-Workstation-Live-(\d+-[0-9.]+)\.x86_64\.iso")
                    if cand:
                        latest = cand
                        break
            latest_iso_compare(results, name="Fedora Workstation", url=url, current_ver=cur, latest_ver=latest)
        elif "alpine-virt-" in url:
            cur = re.search(r"alpine-virt-([0-9.]+)-x86_64\.iso", url).group(1)
            latest = pick_latest_link(alpine_html, r"alpine-virt-([0-9.]+)-x86_64\.iso")
            latest_iso_compare(results, name="Alpine Linux", url=url, current_ver=cur, latest_ver=latest)
        elif "linuxmint-" in url:
            cur = re.search(r"linuxmint-([0-9.]+)-cinnamon", url).group(1)
            latest = pick_latest_link(mint_root, r'href="([0-9]+\.[0-9]+)/"')
            latest_iso_compare(results, name="Linux Mint", url=url, current_ver=cur, latest_ver=latest)
        elif "EndeavourOS_" in url:
            cur = re.search(r"EndeavourOS_[^/]*?([0-9]{4}\.[0-9]{2}\.[0-9]{2})\.iso", url).group(1)
            latest = pick_latest_link(endeavour_html, r"EndeavourOS_[^\"<>]*?([0-9]{4}\.[0-9]{2}\.[0-9]{2})\.iso")
            latest_iso_compare(results, name="EndeavourOS", url=url, current_ver=cur, latest_ver=latest)
        elif "cachyos-desktop-linux-" in url:
            cur = re.search(r"cachyos-desktop-linux-([0-9]+)\.iso", url).group(1)
            latest = pick_latest_link(cachyos_root, r'href="([0-9]{6})/"')
            latest_iso_compare(results, name="CachyOS", url=url, current_ver=cur, latest_ver=latest)
        else:
            results.append(CheckResult("VM ISO", "untracked ISO URL", url, "tracked", "UNTRACKED"))

    return results


def format_markdown(results: list[CheckResult]) -> str:
    problems = [r for r in results if r.status != "OK"]
    lines = [
        "## WolfStack Software Library Freshness Report",
        "",
        f"- Checked items: **{len(results)}**",
        f"- Passing (`OK`): **{len(results) - len(problems)}**",
        f"- Action required: **{len(problems)}**",
        "",
    ]
    if problems:
        lines.extend([
            "### Issues Found",
            "",
            "| Category | Item | Status | Current | Upstream | Detail |",
            "|---|---|---|---|---|---|",
        ])
        for r in problems:
            lines.append(
                f"| {r.category} | {r.item} | **{r.status}** | `{r.current}` | `{r.upstream}` | {r.detail} |"
            )
        lines.append("")

    lines.extend([
        "<details>",
        "<summary>All checked items</summary>",
        "",
        "| Category | Item | Status | Current | Upstream |",
        "|---|---|---|---|---|",
    ])
    for r in results:
        lines.append(f"| {r.category} | {r.item} | {r.status} | `{r.current}` | `{r.upstream}` |")
    lines.extend(["", "</details>", ""])
    return "\n".join(lines)


class SelfTests(unittest.TestCase):
    def test_version_lt(self) -> None:
        self.assertTrue(version_lt("1.6.6", "1.7.7"))
        self.assertTrue(version_lt("13.5.0", "13.10.0"))
        self.assertTrue(version_lt("43-1.6", "45-1.4"))
        self.assertFalse(version_lt("1.7.7", "1.7.7"))
        self.assertFalse(version_lt("26.7", "26.1.2"))

    def test_strip_cfg_test(self) -> None:
        sample = 'fn a() { iso_url: "real" }\n#[cfg(test)]\nmod tests { fn t() { iso_url: "fake" } }'
        stripped = strip_cfg_test(sample)
        self.assertEqual(extract_all_iso_urls(stripped), ["real"])

    def test_untracked_github_release_url_detection(self) -> None:
        sample_bad = 'curl -fsSL https://github.com/foo/bar/releases/download/1.2.3/baz.tar.gz'
        self.assertEqual(
            find_untracked_github_release_urls(sample_bad),
            ["https://github.com/foo/bar/releases/download/1.2.3/baz.tar.gz"],
        )
        sample_ok = (
            'curl -fsSL "https://github.com/foo/bar/releases/download/$TAG/baz.tar.gz"\n'
            'curl -fsSL https://github.com/foo/bar/releases/download/{ver}/baz.tar.gz'
        )
        self.assertEqual(find_untracked_github_release_urls(sample_ok), [])

    def test_extract_actual_repo_sources(self) -> None:
        apps_src = strip_cfg_test(WOLFHOST_APPS_RS.read_text())
        appstore_src = strip_cfg_test(APPSTORE_MOD_RS.read_text())
        self.assertEqual(find_untracked_github_release_urls(apps_src), [])
        self.assertEqual(find_untracked_github_release_urls(appstore_src), [])
        self.assertRegex(extract_rust_const(apps_src, "ROUNDCUBE_VERSION"), r"^\d+\.\d+\.\d+$")
        self.assertGreaterEqual(len(extract_all_iso_urls(appstore_src)), 18)
        self.assertTrue(extract_go_versions(appstore_src))
        self.assertEqual(extract_nodesource_majors(apps_src, appstore_src), {"22"})

    def test_pick_latest_link(self) -> None:
        html = '<a href="debian-13.8.0-amd64-netinst.iso"></a><a href="debian-13.10.0-amd64-netinst.iso"></a>'
        self.assertEqual(
            pick_latest_link(html, r"debian-([0-9.]+)-amd64-netinst\.iso"),
            "13.10.0",
        )
        cachy_html = '<a href="260809/">260809/</a><a href="261123/">261123/</a>'
        self.assertEqual(pick_latest_link(cachy_html, r'href="([0-9]{6})/"'), "261123")
        kubuntu_url = "https://cdimage.ubuntu.com/kubuntu/releases/26.04/release/kubuntu-26.04.1-desktop-amd64.iso"
        self.assertIn("kubuntu-", kubuntu_url)


def run_all_checks() -> list[CheckResult]:
    apps_src = strip_cfg_test(WOLFHOST_APPS_RS.read_text())
    appstore_src = strip_cfg_test(APPSTORE_MOD_RS.read_text())

    results: list[CheckResult] = []
    results.extend(check_wolfhost(apps_src))
    results.extend(check_nodesource(apps_src, appstore_src))
    results.extend(check_appstore_toolchains_and_scripts(appstore_src))
    results.extend(check_appstore_docker_images(appstore_src))
    results.extend(check_appstore_isos(appstore_src))
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify WolfStack software library versions and URLs.")
    parser.add_argument("--self-test", action="store_true", help="Run offline unit tests and exit.")
    parser.add_argument("--markdown-report", type=Path, help="Optional path to write Markdown summary.")
    args = parser.parse_args()

    if args.self_test:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(SelfTests)
        res = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if res.wasSuccessful() else 1

    results = run_all_checks()
    for r in results:
        tag = f"[{r.status:9s}]"
        extra = f" ({r.detail})" if r.detail else ""
        print(f"{tag} {r.category:20s} | {r.item:30s} | current={r.current} | upstream={r.upstream}{extra}")

    md = format_markdown(results)
    if args.markdown_report:
        args.markdown_report.write_text(md, encoding="utf-8")
    step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if step_summary:
        with open(step_summary, "a", encoding="utf-8") as f:
            f.write(md)

    failures = [r for r in results if r.status != "OK"]
    print(f"\nSummary: {len(results)} checked, {len(results) - len(failures)} OK, {len(failures)} failed.")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
