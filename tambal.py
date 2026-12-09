#!/usr/bin/env python3
"""Tambal — BlankOn Linux security report.

Find packages in the BlankOn repository that are still behind Debian's
security fixes. Results are grouped per source package because a maintainer
imports a *package*, not an advisory or a CVE.

This rewrite replaces the old HTML-scraping approach with Debian's official,
structured security-tracker JSON export, so it no longer scrapes
security-tracker.debian.org (which rate-limits aggressive scrapers and breaks
whenever the markup changes).

Data sources:
  * https://security-tracker.debian.org/tracker/data/json
      (source package -> CVE -> per-release status + fixed version)
  * the target repository's Sources.gz index

Usage:
  python3 tambal.py --repo=http://arsip-dev.blankonlinux.id/sinambung/ \
                    --output=./advisories.json --html=./security-advisories
"""
import gzip
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime

TRACKER_JSON_URL = "https://security-tracker.debian.org/tracker/data/json"
TRACKER_CACHE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "tracker.json")
SOURCE_URL = "https://github.com/blankon/tambal"
TRACKER_URL = "https://security-tracker.debian.org/tracker/"
DSA_URL = "https://www.debian.org/security/#DSAS"

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_CACHE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "nvd-cache.json")


def _load_env_file():
    """Load KEY=VALUE pairs from a .env file next to the script, if present."""
    env_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
    if not os.path.exists(env_path):
        return
    with open(env_path) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip().strip('"\''))


_load_env_file()

# Optional. Set NVD_API_KEY (environment or .env) to raise the rate limit
# (5 req/30s keyless -> 50 req/30s with a key). Never hardcode it here.
NVD_API_KEY = os.environ.get("NVD_API_KEY", "")

# Debian security-tracker git repo (source of the DSA list, mapping DSA -> CVEs).
SEC_TRACKER_REPO = "https://salsa.debian.org/security-tracker-team/security-tracker.git"
SEC_TRACKER_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sec-tracker")
DSA_LIST_PATH = os.path.join(SEC_TRACKER_DIR, "data", "DSA", "list")

# debian.org/security page lists each DSA with its mailing-list announcement URL.
DSA_ANNOUNCE_URL = "https://www.debian.org/security/"
DSA_ANNOUNCE_CACHE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dsa-announce.json")


# ── helpers ───────────────────────────────────────────────────────────────────

# Cache for dpkg version comparisons: (a, b) -> bool, avoids repeated subprocess
# calls when many CVEs share the same fixed version.
_VERSION_CACHE = {}


# Fetches that never succeeded, even after every retry. Collected here so the
# generated report can say which data is missing instead of silently dropping it.
FETCH_FAILURES = []


def record_fetch_failure(url, error, attempts):
    FETCH_FAILURES.append({
        "url": url,
        "error": error,
        "attempts": attempts,
        "time": datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z"),
    })


def report_fetch_failures():
    """Print a stderr summary of fetches that never succeeded."""
    if not FETCH_FAILURES:
        return
    print(f"\n{len(FETCH_FAILURES)} fetch(es) failed after retries:", file=sys.stderr)
    for fail in FETCH_FAILURES:
        print(f"  - {fail['url']} ({fail['attempts']} attempt(s)): {fail['error']}",
              file=sys.stderr)


def _fetch_raw(url):
    """Fetch URL bytes with retry logic for transient failures (503, timeouts)."""
    max_retries = 3
    retry_delay = 30

    for attempt in range(max_retries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, timeout=60) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            if e.code == 503 and attempt < max_retries - 1:
                print(f"HTTP 503: Backend unavailable. Retrying in {retry_delay}s... "
                      f"(attempt {attempt + 1}/{max_retries})", file=sys.stderr)
                time.sleep(retry_delay)
                continue
            record_fetch_failure(url, f"HTTP {e.code} {e.reason}", attempt + 1)
            raise
        except (urllib.error.URLError, TimeoutError) as e:
            if attempt < max_retries - 1:
                print(f"Connection error: {e}. Retrying in {retry_delay}s... "
                      f"(attempt {attempt + 1}/{max_retries})", file=sys.stderr)
                time.sleep(retry_delay)
                continue
            record_fetch_failure(url, str(e), attempt + 1)
            raise


def fetch_bytes(url):
    return _fetch_raw(url)


def fetch_text(url):
    return _fetch_raw(url).decode("utf-8")


def version_lt(v1, v2):
    """Return True if v1 < v2 using dpkg version comparison."""
    key = (v1, v2)
    if key in _VERSION_CACHE:
        return _VERSION_CACHE[key]
    result = subprocess.run(
        ["dpkg", "--compare-versions", v1, "lt", v2],
        capture_output=True,
    )
    out = result.returncode == 0
    _VERSION_CACHE[key] = out
    return out


def _is_fresh(path, seconds):
    """Return True if path exists and was modified within the last `seconds`."""
    return os.path.exists(path) and (time.time() - os.path.getmtime(path) < seconds)


def max_version(versions):
    """Return the highest version string (dpkg ordering) from an iterable."""
    best = None
    for v in versions:
        if best is None or version_lt(best, v):
            best = v
    return best


# Severity: prefer the vendor rating embedded in the CVE description
# (e.g. "(Chromium security severity: Critical)"), fall back to Debian's
# per-release urgency (high/medium/low).
SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}
STATE_ORDER = {"fixable_now": 0, "needs_sync": 1, "no_fix": 2}


def report_sort_key(f):
    """HTML row order: severity (unknown last), then status, then package."""
    sev_rank = SEVERITY_RANK.get((f.get("severity") or "").lower(), 0)
    return (-sev_rank, STATE_ORDER.get(f.get("state"), 9), f["package"])


def extract_severity(info):
    """Return a severity label ('Critical'/'High'/'Medium'/'Low') or None."""
    desc = info.get("description", "") or ""
    m = re.search(r"severity:\s*(\w+)", desc)
    if m:
        s = m.group(1).lower()
        if s in SEVERITY_RANK:
            return s.capitalize()
    best = None
    for relinfo in info.get("releases", {}).values():
        u = (relinfo.get("urgency") or "").lower()
        if u in ("high", "medium", "low"):
            if best is None or SEVERITY_RANK[u] > SEVERITY_RANK[best]:
                best = u
    return best.capitalize() if best else None


def max_severity(sevs):
    """Return the highest severity label from a list (or None)."""
    best = None
    for s in sevs:
        if not s:
            continue
        r = SEVERITY_RANK.get(s.lower())
        if r and (best is None or r > SEVERITY_RANK[best.lower()]):
            best = s
    return best


# ── NVD enrichment ────────────────────────────────────────────────────────────

def _nvd_delay():
    # Respect the rolling rate limit: 5 req/30s keyless, 50 req/30s with a key.
    # Sleep a little past the per-request average to stay safely under.
    return 0.7 if NVD_API_KEY else 7.0


def _load_nvd_cache():
    try:
        with open(NVD_CACHE) as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


def _save_nvd_cache(cache):
    with open(NVD_CACHE, "w") as f:
        json.dump(cache, f)


def _fetch_nvd(cve_id, cache):
    """Return {severity, published} for a CVE (or None), using/updating cache.

    Only real CVE IDs are looked up. Failed / not-yet-in-NVD lookups are NOT
    cached, so they get retried on the next run (NVD has a processing backlog).
    """
    if cve_id in cache:
        return cache[cve_id]
    if not re.match(r"^CVE-\d{4}-\d+$", cve_id):
        return None
    headers = {"User-Agent": "Mozilla/5.0"}
    if NVD_API_KEY:
        headers["apiKey"] = NVD_API_KEY
    url = f"{NVD_API_URL}?cveId={cve_id}"
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            data = json.loads(r.read().decode())
    except Exception:
        return None

    vulns = data.get("vulnerabilities", [])
    if not vulns:
        return None

    cve = vulns[0].get("cve", {})
    sev = None
    for mkey in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for entry in cve.get("metrics", {}).get(mkey, []):
            bs = entry.get("cvssData", {}).get("baseSeverity")
            if bs:
                s = bs.upper()
                if sev is None or SEVERITY_RANK.get(s.lower(), 0) > SEVERITY_RANK.get(sev.lower(), 0):
                    sev = s

    result = {"severity": sev, "published": cve.get("published")}
    cache[cve_id] = result
    time.sleep(_nvd_delay())
    return result


def enrich_nvd(findings, no_cache=False):
    """Add NVD severity + published date to each finding's CVEs (cached, throttled)."""
    cache = {} if no_cache else _load_nvd_cache()

    # cve_id -> list of CVE entries across all findings
    cve_map = {}
    for f in findings:
        for c in f["cves"]:
            cve_map.setdefault(c["id"], []).append(c)

    pending = [c for c in cve_map.keys() if re.match(r"^CVE-\d{4}-\d+$", c)]
    print(f"Enriching {len(pending)} unique CVEs from NVD ...", file=sys.stderr)
    for i, cve_id in enumerate(pending, 1):
        nvd = _fetch_nvd(cve_id, cache)
        sev = nvd["severity"] if nvd else None
        pub = nvd["published"] if nvd else None
        for c in cve_map[cve_id]:
            c["nvd_severity"] = sev
            c["published"] = pub
        if i % 20 == 0:
            print(f"  [{i}/{len(pending)}]", file=sys.stderr)

    _save_nvd_cache(cache)

    # Recompute each finding's severity, preferring NVD over the Debian estimate.
    for f in findings:
        sevs = [c.get("nvd_severity") or c.get("severity") for c in f["cves"]]
        f["severity"] = max_severity(sevs)


# ── repo discovery ────────────────────────────────────────────────────────────

def discover_dists(repo_url):
    """Parse HTML directory listing at {repo}/dists/ and return dist names."""
    url = repo_url.rstrip("/") + "/dists/"
    html = fetch_text(url)
    names = re.findall(r'href="([^"/][^"]*/)"', html)
    # The public archive listing carries an `href="../"` parent link. It is
    # not a distribution and must not become a failed fetch.
    return [n.rstrip("/") for n in names if n.rstrip("/") not in (".", "..")]


def fetch_release(repo_url, dist):
    """Return (codename, components list) from a Release file."""
    url = f"{repo_url.rstrip('/')}/dists/{dist}/Release"
    try:
        text = fetch_text(url)
    except Exception:
        return dist, []
    components = []
    for line in text.splitlines():
        if line.startswith("Components:"):
            components = line.split(":", 1)[1].strip().split()
            break
    return dist, components


def fetch_sources(repo_url, dist, component):
    """Fetch and parse Sources.gz; return dict of package -> version."""
    url = f"{repo_url.rstrip('/')}/dists/{dist}/{component}/source/Sources.gz"
    try:
        data = fetch_bytes(url)
    except Exception:
        return {}
    try:
        text = gzip.decompress(data).decode("utf-8")
    except Exception:
        return {}

    packages = {}
    current_pkg = None
    current_ver = None
    for line in text.splitlines():
        if line.startswith("Package:"):
            current_pkg = line.split(":", 1)[1].strip()
            current_ver = None
        elif line.startswith("Version:"):
            current_ver = line.split(":", 1)[1].strip()
            if current_pkg and current_ver:
                existing = packages.get(current_pkg)
                if existing is None or version_lt(existing, current_ver):
                    packages[current_pkg] = current_ver
    return packages


def build_package_index(repo_url):
    """Walk all dists/components and return package -> highest_version map."""
    print(f"Discovering dists at {repo_url} ...", file=sys.stderr)
    dists = discover_dists(repo_url)
    if not dists:
        print("Error: no dists found.", file=sys.stderr)
        sys.exit(1)
    print(f"  Found dists: {', '.join(dists)}", file=sys.stderr)

    index = {}
    for dist in dists:
        _, components = fetch_release(repo_url, dist)
        for component in components:
            print(f"  Fetching {dist}/{component}/source/Sources.gz ...", file=sys.stderr)
            pkgs = fetch_sources(repo_url, dist, component)
            for pkg, ver in pkgs.items():
                existing = index.get(pkg)
                if existing is None or version_lt(existing, ver):
                    index[pkg] = ver

    print(f"  Indexed {len(index)} source packages.", file=sys.stderr)
    return index


# ── image package manifests ───────────────────────────────────────────────────

def _parse_stanzas(text):
    """Yield deb822-style stanzas as dicts, joining folded continuation lines."""
    for block in text.split("\n\n"):
        if not block.strip():
            continue
        fields = {}
        key = None
        for line in block.splitlines():
            if not line:
                continue
            if line.startswith((" ", "\t")):
                if key:
                    fields[key] = (fields[key] + " " + line.strip()).strip()
                continue
            if ":" in line:
                key, value = line.split(":", 1)
                key = key.strip()
                fields.setdefault(key, value.strip())
        if fields:
            yield fields


def _parse_source_field(value, fallback):
    """Split a Packages `Source:` field into (name, version-or-None)."""
    m = re.match(r"^(\S+)(?:\s+\((.+)\))?$", value.strip())
    if not m:
        return fallback, None
    return m.group(1), m.group(2)


def fetch_sources_detail(repo_url, dist, component):
    """Fetch Sources.gz and return (source versions, binary -> source map)."""
    url = f"{repo_url.rstrip('/')}/dists/{dist}/{component}/source/Sources.gz"
    try:
        text = gzip.decompress(fetch_bytes(url)).decode("utf-8")
    except Exception:
        return {}, {}
    versions = {}
    binaries = {}
    for fields in _parse_stanzas(text):
        pkg = fields.get("Package")
        ver = fields.get("Version")
        if not pkg or not ver:
            continue
        if pkg not in versions or version_lt(versions[pkg], ver):
            versions[pkg] = ver
        for binary in fields.get("Binary", "").split(","):
            binary = binary.strip()
            if binary:
                binaries.setdefault(binary, pkg)
    return versions, binaries


def fetch_packages_detail(repo_url, dist, component):
    """Fetch Packages.gz and return binary -> {source, source_version, version}."""
    url = f"{repo_url.rstrip('/')}/dists/{dist}/{component}/binary-amd64/Packages.gz"
    try:
        text = gzip.decompress(fetch_bytes(url)).decode("utf-8")
    except Exception:
        return {}
    packages = {}
    for fields in _parse_stanzas(text):
        pkg = fields.get("Package")
        ver = fields.get("Version")
        if not pkg or not ver:
            continue
        source, source_version = _parse_source_field(fields.get("Source", pkg), pkg)
        existing = packages.get(pkg)
        if existing is None or version_lt(existing["version"], ver):
            packages[pkg] = {
                "source": source,
                "source_version": source_version,
                "version": ver,
            }
    return packages


def build_archive_indexes(repo_url):
    """Build both source and binary indexes from one walk over the archive.

    The source index is what `tambal` already used. The binary index is needed
    to translate an image manifest (binary package names) into Debian source
    package names, which is the unit the security tracker uses.
    """
    print(f"Discovering dists at {repo_url} ...", file=sys.stderr)
    dists = discover_dists(repo_url)
    if not dists:
        print("Error: no dists found.", file=sys.stderr)
        sys.exit(1)
    print(f"  Found dists: {', '.join(dists)}", file=sys.stderr)

    source_index = {}
    binary_from_sources = {}
    binary_index = {}
    for dist in dists:
        _, components = fetch_release(repo_url, dist)
        for component in components:
            print(f"  Fetching {dist}/{component}/source/Sources.gz ...", file=sys.stderr)
            sources, binaries = fetch_sources_detail(repo_url, dist, component)
            for pkg, ver in sources.items():
                existing = source_index.get(pkg)
                if existing is None or version_lt(existing, ver):
                    source_index[pkg] = ver
            for binary, source in binaries.items():
                binary_from_sources.setdefault(binary, source)

            print(f"  Fetching {dist}/{component}/binary-amd64/Packages.gz ...", file=sys.stderr)
            for binary, meta in fetch_packages_detail(repo_url, dist, component).items():
                existing = binary_index.get(binary)
                if existing is None or version_lt(existing["version"], meta["version"]):
                    binary_index[binary] = meta

    # Sources knows about binaries that have already been superseded in the
    # current archive (old kernels, renamed binaries); use it as a fallback.
    for binary, source in binary_from_sources.items():
        if binary not in binary_index:
            binary_index[binary] = {
                "source": source,
                "source_version": None,
                "version": None,
            }

    print(f"  Indexed {len(source_index)} source and {len(binary_index)} binary packages.",
          file=sys.stderr)
    return source_index, binary_index


def load_image_manifest(source):
    """Read a `.packages` manifest from a local path or an http(s) URL.

    The format published next to each ISO is one binary package per line:
    `name<TAB>version`, with an optional `:arch` suffix on the name.
    """
    if source.startswith(("http://", "https://")):
        text = fetch_text(source)
    else:
        with open(source, "r", encoding="utf-8") as f:
            text = f.read()

    manifest = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        name = parts[0].split(":", 1)[0]
        manifest[name] = parts[1]
    return manifest


def _strip_bin_nmu(version):
    """Drop a binary-only upload suffix such as `+b2` or `+b12`."""
    return re.sub(r"\+b\d+$", "", version)


def _normalise_linux_version(source, image_version, archive_version):
    """Neutralise the `7.8.0+7.1.13-1` kernel version trap.

    Some kernel binaries carry a prefix before `+` that is not part of the
    source version. Used naively it sorts above the archive and makes the
    kernel look newer than it is. When the suffix is a valid version at or
    below the archive version, use the suffix.
    """
    if source != "linux" or not archive_version or "+" not in image_version:
        return image_version
    if not version_lt(archive_version, image_version):
        return image_version
    prefix, suffix = image_version.split("+", 1)
    if prefix and suffix and not version_lt(archive_version, suffix):
        return suffix
    return image_version


def build_image_source_index(manifest, binary_index, source_index):
    """Translate a binary package manifest into source package versions."""
    image_index = {}
    unmapped = []
    for binary, binary_version in manifest.items():
        meta = binary_index.get(binary)
        if meta:
            source = meta["source"]
            # If the image ships exactly the binary build currently in the
            # archive, trust the archive's source version (it handles packages
            # whose binary and source versions differ, e.g. signed kernels).
            if meta.get("source_version") and meta.get("version") == binary_version:
                source_version = meta["source_version"]
            else:
                source_version = _strip_bin_nmu(binary_version)
        elif binary in source_index:
            source = binary
            source_version = _strip_bin_nmu(binary_version)
        else:
            # The image ships something the archive does not know about (for
            # example a third-party package). Keep it as its own source name so
            # the finding can still be reported as `needs_sync` with a null
            # archive version instead of being silently dropped.
            source = binary
            source_version = _strip_bin_nmu(binary_version)
            unmapped.append(binary)

        source_version = _normalise_linux_version(
            source, source_version, source_index.get(source))
        existing = image_index.get(source)
        if existing is None or version_lt(existing, source_version):
            image_index[source] = source_version
    return image_index, unmapped


STATE_LABELS = {
    "fixable_now": "Upgrade available",
    "needs_sync": "Archive update needed",
    "no_fix": "No fix yet",
}


def _cve_entry(cve, info, fixed_version=None):
    return {
        "id": cve,
        "fixed_version": fixed_version,
        "description": info.get("description", ""),
        "severity": extract_severity(info),
    }


def build_image_findings(image_index, archive_index, tracker):
    """Evaluate the packages shipped in an image, not the whole archive.

    `fixable_now` requires the archive to already contain the exact sid fix we
    are comparing against. Merely being newer than the image is not enough:
    an archive version that is still below the sid fix cannot resolve the
    vulnerability (this is the kernel case).
    """
    findings = []
    for pkg, image_version in image_index.items():
        cves = tracker.get(pkg)
        if not cves:
            continue

        fixed_map = {}
        open_cves = []
        for cve, info in cves.items():
            if not isinstance(info, dict):
                continue
            sid = info.get("releases", {}).get("sid", {})
            status = sid.get("status")
            if status == "resolved":
                fixed_version = sid.get("fixed_version")
                if fixed_version and fixed_version != "0" and version_lt(image_version, fixed_version):
                    fixed_map.setdefault(fixed_version, []).append(cve)
            elif status in ("open", "undetermined"):
                open_cves.append(cve)

        if not fixed_map and not open_cves:
            continue

        if fixed_map:
            target = max_version(fixed_map.keys())
            archive_version = archive_index.get(pkg)
            if archive_version is not None and not version_lt(archive_version, target):
                state = "fixable_now"
            else:
                state = "needs_sync"

            cve_list = []
            for fixed_version, ids in fixed_map.items():
                for cve in ids:
                    cve_list.append(_cve_entry(cve, cves[cve], fixed_version))
            cve_list.sort(key=lambda c: c["fixed_version"], reverse=True)
            cve_list = cve_list[:100]
        else:
            # No upstream fix at all (or only an unfixed sid status).
            target = None
            archive_version = archive_index.get(pkg)
            state = "no_fix"
            cve_list = [_cve_entry(cve, cves[cve]) for cve in open_cves]
            cve_list.sort(key=lambda c: c["id"])
            cve_list = cve_list[:100]

        sev = max_severity([c["severity"] for c in cve_list])

        release_map = {}
        for cve in cve_list:
            if not cve["fixed_version"]:
                continue
            for rel, relinfo in cves[cve["id"]].get("releases", {}).items():
                if relinfo.get("status") != "resolved":
                    continue
                rfv = relinfo.get("fixed_version")
                if not rfv or rfv == "0":
                    continue
                if rel not in release_map or version_lt(release_map[rel], rfv):
                    release_map[rel] = rfv
        stable_releases = [
            {"release": r, "version": release_map[r]}
            for r in sorted(release_map)
        ]

        findings.append({
            "package": pkg,
            "severity": sev,
            "our_version": archive_version,
            "fixed_version": target,
            "image_version": image_version,
            "archive_version": archive_version,
            "state": state,
            "stable_releases": stable_releases,
            "cves": cve_list,
        })

    findings.sort(key=lambda f: (STATE_ORDER.get(f["state"], 9), f["package"]))
    return findings


# ── tracker data ──────────────────────────────────────────────────────────────

def load_tracker(no_cache=False):
    """Download (and cache) the security-tracker JSON export (24h TTL)."""
    if not no_cache and _is_fresh(TRACKER_CACHE, 86400):
        print(f"Using cached tracker data: {TRACKER_CACHE}", file=sys.stderr)
        with open(TRACKER_CACHE) as f:
            return json.load(f)

    print(f"Downloading {TRACKER_JSON_URL} ...", file=sys.stderr)
    data = fetch_bytes(TRACKER_JSON_URL)
    tracker = json.loads(data.decode("utf-8"))
    with open(TRACKER_CACHE, "w") as f:
        json.dump(tracker, f)
    print(f"  Cached {len(tracker)} packages to {TRACKER_CACHE}", file=sys.stderr)
    return tracker


# ── DSA list ──────────────────────────────────────────────────────────────────

def _ensure_dsa_list(no_cache=False):
    """Ensure data/DSA/list exists via a shallow sparse clone (refreshed daily)."""
    if not no_cache and _is_fresh(DSA_LIST_PATH, 86400):
        return DSA_LIST_PATH

    print("Fetching DSA list (shallow sparse clone) ...", file=sys.stderr)
    if os.path.isdir(SEC_TRACKER_DIR):
        shutil.rmtree(SEC_TRACKER_DIR)
    subprocess.run(
        ["git", "clone", "--depth", "1", "--filter=blob:none", "--sparse",
         SEC_TRACKER_REPO, SEC_TRACKER_DIR],
        capture_output=True,
    )
    subprocess.run(
        ["git", "-C", SEC_TRACKER_DIR, "sparse-checkout", "set", "data/DSA"],
        capture_output=True,
    )
    return DSA_LIST_PATH if os.path.exists(DSA_LIST_PATH) else None


def parse_dsa_list(text):
    """Parse data/DSA/list into {CVE: DSA-id} and {DSA-id: YYYY-MM-DD} maps."""
    dsa_map = {}
    dsa_dates = {}
    current = None
    for line in text.splitlines():
        m = re.match(r"\[(\d{2} \w{3} \d{4})\]\s+(DSA-\d+-\d+)\s+", line)
        if m:
            current = m.group(2)
            dsa_dates[current] = _parse_dsa_date(m.group(1))
            continue
        if current:
            m2 = re.search(r"\{([^}]*)\}", line)
            if m2:
                for cve in m2.group(1).split():
                    if cve.startswith("CVE-"):
                        dsa_map.setdefault(cve, current)
    return dsa_map, dsa_dates


def _parse_dsa_date(s):
    """Parse a DSA list date like '24 Sep 2026' -> 'YYYY-MM-DD'."""
    try:
        return datetime.strptime(s, "%d %b %Y").strftime("%Y-%m-%d")
    except ValueError:
        return s


def load_dsa_map(no_cache=False):
    """Return ({CVE: DSA-id}, {DSA-id: date}) from data/DSA/list."""
    path = _ensure_dsa_list(no_cache=no_cache)
    if not path:
        print("Warning: could not fetch the DSA list.", file=sys.stderr)
        return {}, {}
    with open(path) as f:
        dsa_map, dsa_dates = parse_dsa_list(f.read())
    print(f"Loaded {len(dsa_map)} CVE->DSA mappings.", file=sys.stderr)
    return dsa_map, dsa_dates


def load_dsa_announce(no_cache=False):
    """Fetch the DSA -> announcement URL mapping from debian.org/security."""
    if not no_cache and _is_fresh(DSA_ANNOUNCE_CACHE, 86400):
        with open(DSA_ANNOUNCE_CACHE) as f:
            return json.load(f)
    try:
        html = fetch_text(DSA_ANNOUNCE_URL)
    except Exception:
        print("Warning: could not fetch debian.org/security.", file=sys.stderr)
        return {}
    announce = {}
    for m in re.finditer(
        r'href="(https://lists\.debian\.org/debian-security-announce/[^"]+)"[^>]*>\s*(DSA-\d+-\d+)',
        html,
    ):
        announce[m.group(2)] = m.group(1)
    with open(DSA_ANNOUNCE_CACHE, "w") as f:
        json.dump(announce, f)
    print(f"Loaded {len(announce)} DSA announcement URLs.", file=sys.stderr)
    return announce


# ── evaluate ──────────────────────────────────────────────────────────────────

def evaluate(package_index, tracker):
    """For each package in the repo, find CVEs whose sid fix is newer than ours.

    A package is flagged when at least one CVE is 'resolved' in sid at a version
    above what the repo ships (i.e. the repo is missing that security fix).
    """
    findings = []
    for pkg, our_ver in package_index.items():
        cves = tracker.get(pkg)
        if not cves:
            continue

        # fixed_version -> list of CVE ids resolved at that version in sid
        fixed_map = {}
        for cve, info in cves.items():
            if not isinstance(info, dict):
                continue
            sid = info.get("releases", {}).get("sid", {})
            if sid.get("status") != "resolved":
                continue
            fv = sid.get("fixed_version")
            if fv and fv != "0":
                fixed_map.setdefault(fv, []).append(cve)

        if not fixed_map:
            continue

        # Only versions strictly above ours mean we're missing a fix.
        vuln_versions = [fv for fv in fixed_map if version_lt(our_ver, fv)]
        if not vuln_versions:
            continue

        target = max_version(vuln_versions)

        cve_list = []
        for fv in vuln_versions:
            for cve in fixed_map[fv]:
                info = cves[cve]
                cve_list.append({
                    "id": cve,
                    "fixed_version": fv,
                    "description": info.get("description", ""),
                    "severity": extract_severity(info),
                })
        # Show highest-version CVEs first; cap the list for huge packages.
        cve_list.sort(key=lambda c: c["fixed_version"], reverse=True)
        cve_list = cve_list[:100]

        sev = max_severity([c["severity"] for c in cve_list])

        # Per-release fixed versions (for the "stable releases" view).
        release_map = {}
        for fv in vuln_versions:
            for cve in fixed_map[fv]:
                for rel, relinfo in cves[cve].get("releases", {}).items():
                    if relinfo.get("status") != "resolved":
                        continue
                    rfv = relinfo.get("fixed_version")
                    if not rfv or rfv == "0":
                        continue
                    if rel not in release_map or version_lt(release_map[rel], rfv):
                        release_map[rel] = rfv
        stable_releases = [
            {"release": r, "version": release_map[r]}
            for r in sorted(release_map)
        ]

        findings.append({
            "package": pkg,
            "severity": sev,
            "our_version": our_ver,
            "fixed_version": target,
            "stable_releases": stable_releases,
            "cves": cve_list,
        })

    # Newest / largest gap first is more useful for triage.
    findings.sort(key=lambda f: f["package"])
    return findings


# ── html report ───────────────────────────────────────────────────────────────

PAGE_STYLE = """
    :root {
      --bg: #ffffff;
      --fg: #18181b;
      --muted: #71717a;
      --border: #e4e4e7;
      --subtle: #f4f4f5;
      --subtle-2: #fafafa;
      --accent: #f0f4ff;
      --link: #1a73e8;
      --ok: #27ae60;
      --bad: #c0392b;
      --nav-bg: rgba(245, 245, 245, 0.8);
      --nav-solid: #f5f5f5;
      --nav-border: rgba(204, 204, 204, 0.5);
      --nav-fg: #737373;
      --nav-fg-hover: #0a0a0a;
      --nav-hover-bg: rgba(209, 209, 209, 0.5);
    }
    @media (prefers-color-scheme: dark) {
      :root {
        --bg: #09090b;
        --fg: #fafafa;
        --muted: #a1a1aa;
        --border: #27272a;
        --subtle: #18181b;
        --subtle-2: #141417;
        --accent: #1c2333;
        --link: #6ea8fe;
        --ok: #4ade80;
        --bad: #f87171;
        --nav-bg: rgba(18, 18, 18, 0.8);
        --nav-solid: #121212;
        --nav-border: rgba(102, 102, 102, 0.2);
        --nav-fg: rgba(179, 179, 179, 0.8);
        --nav-fg-hover: #ebebeb;
        --nav-hover-bg: rgba(104, 104, 104, 0.3);
      }
    }
    * { box-sizing: border-box; }
    html { -webkit-text-size-adjust: 100%; }
    body {
      margin: 0;
      background: var(--bg);
      color: var(--fg);
      font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Ubuntu,
                   'Helvetica Neue', system-ui, sans-serif;
      -webkit-font-smoothing: antialiased;
    }
    a { color: var(--link); }

    /* ── top bar (ported from blankon.id) ─────────────────────────────── */
    .nav {
      position: sticky; top: 0; z-index: 50;
      background: var(--nav-bg);
      backdrop-filter: blur(16px);
      -webkit-backdrop-filter: blur(16px);
      border-bottom: 1px solid var(--nav-border);
    }
    .nav-inner {
      max-width: 1400px; margin: 0 auto;
      display: flex; align-items: center; gap: 1rem;
      padding: 0 1rem; height: 56px;
    }
    .nav-logo { display: inline-flex; align-items: center; }
    .nav-logo img { height: 24px; width: auto; display: block; }
    .nav-logo img.dark-only { display: none; }
    @media (prefers-color-scheme: dark) {
      .nav-logo img.light-only { display: none; }
      .nav-logo img.dark-only { display: block; }
    }
    .nav-toggle {
      display: none; background: none; border: 0; cursor: pointer;
      color: var(--nav-fg); padding: 0.5rem; margin: 0 -0.5rem 0 auto;
    }
    .nav-links {
      display: flex; align-items: center; gap: 0.25rem;
      margin-right: auto;
      font-size: 0.875rem;
    }
    .nav-links a, .nav-links button {
      display: inline-flex; align-items: center; gap: 0.375rem;
      padding: 0.5rem; border: 0; background: none; cursor: pointer;
      font: inherit; color: var(--nav-fg); text-decoration: none;
      transition: color 0.15s;
    }
    .nav-links a:hover, .nav-links button:hover { color: var(--nav-fg-hover); }
    .nav-links .ext { width: 14px; height: 14px; opacity: 0.7; flex-shrink: 0; }
    .nav-drop { position: relative; }
    .nav-drop > ul {
      list-style: none; margin: 0; padding: 0.25rem 0;
      min-width: 170px;
      position: absolute; left: 0; top: 100%;
      background: var(--nav-solid); border: 1px solid var(--nav-border);
      border-radius: 0.375rem; box-shadow: 0 4px 12px rgba(0, 0, 0, 0.12);
      visibility: hidden; opacity: 0; transition: opacity 0.15s;
    }
    .nav-drop.open > ul { visibility: visible; opacity: 1; }
    .nav-drop a { display: flex; padding: 0.5rem 1rem; width: 100%; }
    .nav-drop a:hover { background: var(--nav-hover-bg); }
    .nav-caret { width: 12px; height: 12px; transition: transform 0.15s; }
    .nav-drop.open .nav-caret { transform: rotate(180deg); }

    @media (max-width: 860px) {
      .nav-toggle { display: inline-flex; }
      .nav-links {
        display: none; position: absolute; left: 0; right: 0; top: 56px;
        flex-direction: column; align-items: stretch; gap: 0;
        background: var(--nav-solid); border-bottom: 1px solid var(--nav-border);
        padding: 0.5rem 1rem 1rem;
      }
      .nav-links.open { display: flex; }
      .nav-links a, .nav-links button { padding: 0.625rem 0; }
      .nav-drop > ul {
        position: static; visibility: visible; opacity: 1;
        border: 0; box-shadow: none; background: none; margin: 0;
        min-width: 0; display: none;
      }
      .nav-drop.open > ul { display: block; }
      .nav-drop a { padding: 0.625rem 0 0.625rem 1rem; }
      .nav-drop a:hover { background: none; }
    }

    /* ── report ───────────────────────────────────────────────────────── */
    main { max-width: 1400px; margin: 0 auto; padding: 1.5rem 1rem 3rem; }
    h1 { font-size: 1.4rem; margin: 0 0 0.25rem; }
    .meta { color: var(--muted); font-size: 0.9rem; margin-bottom: 1.5rem; overflow-wrap: anywhere; }
    .summary { font-weight: bold; margin-bottom: 1rem; }
    .summary.bad { color: var(--bad); }
    .summary.ok { color: var(--ok); }
    table { border-collapse: collapse; width: 100%; font-size: 0.88rem; }
    th, td { border: 1px solid var(--border); padding: 0.45rem 0.65rem; vertical-align: top; }
    th { background: var(--subtle); text-align: left; white-space: nowrap; }
    tr:hover > td { background: var(--subtle-2); }
    table.inner { font-size: 0.82rem; border: none; width: auto; }
    table.inner th, table.inner td { border: 1px solid var(--border); padding: 0.25rem 0.5rem; }
    table.inner th { background: var(--subtle-2); }
    .grp { background: var(--subtle); font-style: italic; font-size: 0.82em; }
    .cve-head { background: var(--accent); font-weight: bold; font-size: 0.82em; }
    .cve-list { font-size: 0.85em; color: var(--muted); margin-top: 0.25rem; }
    .none { color: var(--muted); }
    .ver-above { color: var(--ok); font-weight: bold; }
    .ver-below { color: var(--bad); font-weight: bold; }
    .failures { margin-top: 2.5rem; }
    .failures h2 { font-size: 1.05rem; margin: 0 0 0.25rem; }
    .failures .note { color: var(--muted); font-size: 0.88rem; margin: 0 0 0.75rem; }
    .failures .url { word-break: break-all; }
    .failures .err { color: var(--bad); }
    .ver-our { color: var(--bad); font-weight: bold; }
    .ver-fix { color: var(--ok); font-weight: bold; }
    .sev-critical { color: var(--bad); font-weight: bold; }
    .sev-high { color: #e67e22; font-weight: bold; }
    .sev-medium { color: #b8860b; }
    .sev-low { color: var(--muted); }
    /* ── filter panel ─────────────────────────────────────────────────── */
    .filter-panel { border: 1px solid var(--border); border-radius: 0.6rem; padding: 0.85rem 1rem;
      margin: 0.75rem 0 1rem; background: var(--subtle-2); }
    .fp-row { display: flex; align-items: center; gap: 0.75rem; padding: 0.35rem 0; flex-wrap: wrap;
      position: relative; }
    .fp-search input { font: inherit; padding: 0.45rem 0.7rem; width: min(360px, 100%);
      border: 1px solid var(--border); background: var(--bg); color: var(--fg); border-radius: 0.375rem; }
    .fp-label { width: 4.5rem; flex-shrink: 0; color: var(--muted); font-size: 0.78rem;
      text-transform: uppercase; letter-spacing: 0.05em; }
    .chips { display: flex; gap: 0.4rem; flex-wrap: wrap; align-items: center; }
    .chip { --c: var(--fg); font: inherit; font-size: 0.82rem; cursor: pointer; padding: 0.28rem 0.7rem;
      border-radius: 999px; border: 1px solid var(--border); background: transparent; color: var(--c);
      display: inline-flex; align-items: center; gap: 0.35rem; }
    .chip:hover:not(:disabled) { border-color: var(--c); }
    .chip:focus-visible, .pager button:focus-visible, .fp-help summary:focus-visible {
      outline: 2px solid var(--link); outline-offset: 2px; }
    .chip .n { font-variant-numeric: tabular-nums; font-size: 0.75rem; padding: 0 0.4rem;
      border-radius: 999px; background: var(--subtle); color: var(--muted); }
    .chip[aria-pressed="true"] { background: var(--c); border-color: var(--c); color: var(--bg); font-weight: 600; }
    .chip[aria-pressed="true"] .n { background: rgba(0, 0, 0, 0.18); color: var(--bg); }
    .chip[aria-pressed="true"]::before { content: "✓"; font-size: 0.75rem; }
    .chip:disabled { opacity: 0.35; cursor: not-allowed; }
    .chip.critical { --c: var(--bad); }
    .chip.high { --c: #e67e22; }
    .chip.medium { --c: #b8860b; }
    .chip.low, .chip.unknown { --c: var(--muted); }
    .chip.fixable_now { --c: var(--ok); }
    .chip.needs_sync { --c: #b8860b; }
    .chip.no_fix { --c: var(--bad); }
    .fp-help { font-size: 0.82rem; margin-left: 0.25rem; }
    .fp-help summary { color: var(--link); cursor: pointer; list-style: none; }
    .fp-help summary::-webkit-details-marker { display: none; }
    .fp-help summary::before { content: "ⓘ "; }
    /* Anchored to the Status row (not the trigger) so it never leaves the panel. */
    .fp-help-list { position: absolute; top: calc(100% + 0.2rem); left: 0; z-index: 20;
      width: min(440px, 100%); margin: 0; padding: 0.6rem 0.8rem; border: 1px solid var(--border);
      border-radius: 0.4rem; background: var(--bg); box-shadow: 0 8px 24px rgba(0, 0, 0, 0.25); }
    .fp-help-list dt { font-weight: 600; margin-top: 0.35rem; }
    .fp-help-list dt:first-child { margin-top: 0; }
    .fp-help-list dd { margin: 0.1rem 0 0 1.1rem; color: var(--muted); }
    .dot { display: inline-block; width: 0.55rem; height: 0.55rem; border-radius: 50%; margin-right: 0.45rem; }
    .dot.fixable_now { background: var(--ok); }
    .dot.needs_sync { background: #b8860b; }
    .dot.no_fix { background: var(--bad); }
    .fp-foot { display: flex; gap: 0.9rem; align-items: center; flex-wrap: wrap; border-top: 1px solid var(--border);
      margin-top: 0.5rem; padding-top: 0.6rem; font-size: 0.88rem; }
    #result-count { font-weight: 600; }
    #result-count:empty { display: none; }
    .sort-note { color: var(--muted); }
    .per-page { color: var(--muted); display: inline-flex; align-items: center; gap: 0.4rem; }
    .per-page select { font: inherit; font-size: 0.85rem; padding: 0.2rem 0.4rem; border: 1px solid var(--border);
      background: var(--bg); color: var(--fg); border-radius: 0.375rem; }
    .linkish { font: inherit; background: none; border: 0; color: var(--link); cursor: pointer; padding: 0;
      text-decoration: underline; }
    .fp-foot .linkish { margin-left: auto; }
    .empty { color: var(--muted); padding: 1.5rem; text-align: center; border: 1px dashed var(--border); }
    /* Paging scrolls the table into view; keep it clear of the 56px sticky nav. */
    #report { scroll-margin-top: 4.5rem; }
    .pager { display: flex; gap: 0.3rem; justify-content: center; align-items: center;
      margin: 1.25rem 0; flex-wrap: wrap; }
    .pager button { font: inherit; font-size: 0.88rem; min-width: 2.2rem; padding: 0.35rem 0.6rem;
      border: 1px solid var(--border); background: var(--bg); color: var(--fg);
      border-radius: 0.375rem; cursor: pointer; }
    .pager button[aria-current="page"] { background: var(--fg); color: var(--bg); font-weight: 600; }
    .pager button:disabled { opacity: 0.4; cursor: default; }
    .pager .gap { color: var(--muted); padding: 0 0.2rem; }
    /* Without JavaScript: no live controls; chips read as count badges. */
    .no-js .fp-search, .no-js .per-page, .no-js #pager, .no-js #filter-clear, .no-js .fp-help { display: none; }
    .no-js .chip:disabled { opacity: 1; cursor: default; }
    details.cve-rest { display: inline; }
    details.cve-rest > summary { display: inline-block; list-style: none; cursor: pointer;
      color: var(--link); font-size: 0.95em; padding: 0 0.5rem; margin-left: 0.2rem;
      border: 1px solid var(--border); border-radius: 999px; }
    details.cve-rest > summary::-webkit-details-marker { display: none; }
    details.cve-rest[open] > summary { font-size: 0; padding: 0; border: 0; margin: 0; }
    details.cve-rest[open] > summary::after { content: "Show less"; font-size: 0.8rem; margin: 0 0.3rem;
      padding: 0 0.5rem; border: 1px solid var(--border); border-radius: 999px; }
    .state-fixable_now { color: var(--ok); font-weight: bold; }
    .state-needs_sync { color: #b8860b; font-weight: bold; }
    .state-no_fix { color: var(--bad); font-weight: bold; }
    footer {
      margin-top: 2.5rem; padding-top: 1rem;
      border-top: 1px solid var(--border);
      color: var(--muted); font-size: 0.88rem; overflow-wrap: anywhere;
    }

    @media (max-width: 860px) {
      table.report, table.report > tbody, table.report > tbody > tr,
      table.report > tbody > tr > td { display: block; width: 100%; }
      table.report > thead { display: none; }
      table.report { border: 0; }
      table.report > tbody > tr {
        border: 1px solid var(--border); border-radius: 0.5rem;
        margin-bottom: 1rem; padding: 0.25rem 0.75rem; overflow: hidden;
      }
      table.report > tbody > tr:hover > td { background: none; }
      table.report > tbody > tr > td {
        border: 0; border-bottom: 1px solid var(--border);
        padding: 0.55rem 0; overflow-wrap: anywhere;
      }
      table.report > tbody > tr > td:last-child { border-bottom: 0; }
      table.report > tbody > tr > td::before {
        content: attr(data-label);
        display: block; font-size: 0.72rem; text-transform: uppercase;
        letter-spacing: 0.04em; color: var(--muted); margin-bottom: 0.15rem;
      }
      table.inner { width: 100%; font-size: 0.78rem; }
      .fp-label { width: 100%; }
      .fp-foot .linkish { margin-left: 0; }
      table.inner th, table.inner td { white-space: normal; }
    }
"""

NAV_HTML = """
<header class="nav">
  <div class="nav-inner">
    <a class="nav-logo" href="https://blankonlinux.id/en">
      <img class="light-only" src="https://blankonlinux.id/logo-black.png" alt="BlankOn" width="796" height="189">
      <img class="dark-only" src="https://blankonlinux.id/logo-white.png" alt="BlankOn" width="796" height="189">
    </a>
    <button class="nav-toggle" type="button" aria-label="Menu" aria-expanded="false" aria-controls="nav-links">
      <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
        <path d="M4 6h16M4 12h16M4 18h16"/>
      </svg>
    </button>
    <nav class="nav-links" id="nav-links">
      <a href="https://blankonlinux.id/en/download">Download</a>
      <a href="https://blankonlinux.id/en/wiki/">Wiki</a>
      <div class="nav-drop">
        <button type="button" aria-expanded="false" aria-haspopup="menu">
          Development
          <svg class="nav-caret" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M6 9l6 6 6-6"/></svg>
        </button>
        <ul>
          <li><a href="https://blankonlinux.id/en/team">Team</a></li>
          <li><a href="https://irgsh.blankonlinux.id/">IRGSH</a></li>
          <li><a href="https://packages.blankonlinux.id/">Packages</a></li>
          <li><a href="https://security.blankonlinux.id/" target="_blank" rel="noopener noreferrer">Security</a></li>
          <li><a href="https://jahitan.blankonlinux.id/" target="_blank" rel="noopener noreferrer">Jahitan<svg class="ext" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/><path d="M15 3h6v6"/><path d="M10 14 21 3"/></svg></a></li>
          <li><a href="https://arsip.blankonlinux.id/" target="_blank" rel="noopener noreferrer">Arsip<svg class="ext" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/><path d="M15 3h6v6"/><path d="M10 14 21 3"/></svg></a></li>
          <li><a href="https://arsip-dev.blankonlinux.id/" target="_blank" rel="noopener noreferrer">Arsip Dev<svg class="ext" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/><path d="M15 3h6v6"/><path d="M10 14 21 3"/></svg></a></li>
          <li><a href="https://github.com/blankon" target="_blank" rel="noopener noreferrer">Github<svg class="ext" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/><path d="M15 3h6v6"/><path d="M10 14 21 3"/></svg></a></li>
        </ul>
      </div>
      <a href="https://blankon.id/en/sponsorship" target="_blank" rel="noopener noreferrer">Sponsorship<svg class="ext" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/><path d="M15 3h6v6"/><path d="M10 14 21 3"/></svg></a>
      <a href="https://blankon.id/en/donate" target="_blank" rel="noopener noreferrer">Donate<svg class="ext" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/><path d="M15 3h6v6"/><path d="M10 14 21 3"/></svg></a>
    </nav>
  </div>
</header>
"""

NAV_SCRIPT = """
  (function () {
    var toggle = document.querySelector('.nav-toggle');
    var links = document.getElementById('nav-links');
    toggle.addEventListener('click', function () {
      var open = links.classList.toggle('open');
      toggle.setAttribute('aria-expanded', String(open));
    });

    // Hover opens the dropdown on pointer devices; touch devices tap it open.
    var drop = document.querySelector('.nav-drop');
    var dropBtn = drop.querySelector('button');
    var canHover = function () { return window.matchMedia('(hover: hover)').matches; };
    var closeTimer = null;

    function setDrop(open) {
      drop.classList.toggle('open', open);
      dropBtn.setAttribute('aria-expanded', String(open));
    }
    // Closing is delayed so the cursor can wander off the menu and back
    // without the panel vanishing under it.
    drop.addEventListener('mouseenter', function () {
      clearTimeout(closeTimer);
      if (canHover()) setDrop(true);
    });
    drop.addEventListener('mouseleave', function () {
      if (!canHover()) return;
      clearTimeout(closeTimer);
      closeTimer = setTimeout(function () { setDrop(false); }, 100);
    });

    dropBtn.addEventListener('click', function (event) {
      event.stopPropagation();
      clearTimeout(closeTimer);
      setDrop(canHover() ? true : !drop.classList.contains('open'));
    });
    document.addEventListener('click', function (event) {
      if (!drop.contains(event.target)) {
        clearTimeout(closeTimer);
        setDrop(false);
      }
    });
    document.addEventListener('keydown', function (event) {
      if (event.key === 'Escape') {
        clearTimeout(closeTimer);
        setDrop(false);
        links.classList.remove('open');
        toggle.setAttribute('aria-expanded', 'false');
      }
    });
  })();
"""

FILTER_SCRIPT = """<script>
(function () {
  // ── pure core: no DOM, unit-tested with Node (test_tambal_report.py) ──
  var TF = {};
  TF.GROUPS = {
    sev: ['critical', 'high', 'medium', 'low', 'unknown'],
    state: ['fixable_now', 'needs_sync', 'no_fix'],
    dsa: ['has', 'none']
  };
  var GROUP_NAMES = ['sev', 'state', 'dsa'];
  var PER_VALUES = ['25', '50', '100', 'all'];
  var DEFAULT_PER = '50';

  TF.parseQuery = function (search) {
    var p = new URLSearchParams(search);
    var st = { q: p.get('q') || '', sel: {}, per: DEFAULT_PER, page: 1 };
    GROUP_NAMES.forEach(function (g) {
      var wanted = (p.get(g) || '').split(',');
      st.sel[g] = TF.GROUPS[g].filter(function (v) { return wanted.indexOf(v) !== -1; });
    });
    if (PER_VALUES.indexOf(p.get('per')) !== -1) st.per = p.get('per');
    var page = p.get('page') || '';
    if (/^[1-9][0-9]*$/.test(page)) st.page = parseInt(page, 10);
    return st;
  };

  TF.toQuery = function (st) {
    var p = new URLSearchParams();
    if (st.q) p.set('q', st.q);
    GROUP_NAMES.forEach(function (g) {
      if (st.sel[g].length) p.set(g, st.sel[g].join(','));
    });
    if (st.per !== DEFAULT_PER) p.set('per', st.per);
    if (st.page > 1) p.set('page', String(st.page));
    return p.toString().replace(/%2C/g, ',');
  };

  // OR within a group, AND across groups and search. `skipGroup` leaves one
  // group out, which is how facet counts are computed.
  TF.matches = function (row, st, skipGroup) {
    var q = st.q.toLowerCase().trim();
    if (q && row.pkg.indexOf(q) === -1) return false;
    for (var i = 0; i < GROUP_NAMES.length; i++) {
      var g = GROUP_NAMES[i];
      if (g === skipGroup || !st.sel[g].length) continue;
      if (st.sel[g].indexOf(row[g]) === -1) return false;
    }
    return true;
  };

  TF.facetCounts = function (rows, st) {
    var counts = {};
    GROUP_NAMES.forEach(function (g) {
      counts[g] = {};
      TF.GROUPS[g].forEach(function (v) { counts[g][v] = 0; });
      rows.forEach(function (row) {
        if (counts[g].hasOwnProperty(row[g]) && TF.matches(row, st, g)) counts[g][row[g]] += 1;
      });
    });
    return counts;
  };

  TF.paginate = function (total, per, page) {
    var size = per === 'all' ? Math.max(total, 1) : parseInt(per, 10);
    var pages = Math.max(1, Math.ceil(total / size));
    page = Math.min(Math.max(page, 1), pages);
    var start = (page - 1) * size;
    return { page: page, pages: pages, start: start, end: Math.min(start + size, total) };
  };

  TF.pageWindow = function (page, pages) {
    var out = [];
    var last = 0;
    for (var i = 1; i <= pages; i++) {
      if (i === 1 || i === pages || Math.abs(i - page) <= 1) {
        if (last && i - last > 1) out.push('…');
        out.push(i);
        last = i;
      }
    }
    return out;
  };

  if (typeof module === 'object' && module.exports) module.exports = TF;
  if (typeof document === 'undefined') return;

  // ── DOM layer ──
  document.documentElement.classList.remove('no-js');
  var input = document.getElementById('filter-pkg');
  if (!input) return;  // no findings: no panel, nothing to wire

  var table = document.getElementById('report');
  var perSel = document.getElementById('per-page');
  var countEl = document.getElementById('result-count');
  var clearBtn = document.getElementById('filter-clear');
  var emptyEl = document.getElementById('empty-state');
  var pager = document.getElementById('pager');
  var help = document.querySelector('.fp-help');
  var chips = Array.prototype.slice.call(document.querySelectorAll('.chip'));
  var rows = Array.prototype.map.call(table.querySelectorAll('tbody tr[data-pkg]'), function (tr) {
    return {
      el: tr,
      pkg: tr.getAttribute('data-pkg') || '',
      sev: tr.getAttribute('data-sev') || '',
      state: tr.getAttribute('data-state') || '',
      dsa: (tr.getAttribute('data-dsa') || '').trim() ? 'has' : 'none'
    };
  });
  var total = rows.length;

  // Groups the report does not render (no Status row in archive mode, no DSA
  // row under --no-dsa) must never filter, even if a shared link asks.
  var present = {};
  chips.forEach(function (c) { present[c.getAttribute('data-group')] = true; });

  var st = TF.parseQuery(location.search);
  GROUP_NAMES.forEach(function (g) { if (!present[g]) st.sel[g] = []; });
  input.value = st.q;
  perSel.value = st.per;
  chips.forEach(function (c) {
    var on = st.sel[c.getAttribute('data-group')].indexOf(c.getAttribute('data-value')) !== -1;
    c.setAttribute('aria-pressed', String(on));
    c.disabled = false;
  });

  function isActive() {
    return !!st.q || GROUP_NAMES.some(function (g) { return st.sel[g].length > 0; });
  }

  function pageControl(label, target, opts) {
    var b = document.createElement('button');
    b.type = 'button';
    b.textContent = label;
    if (opts.ariaLabel) b.setAttribute('aria-label', opts.ariaLabel);
    if (opts.current) b.setAttribute('aria-current', 'page');
    if (opts.disabled) b.disabled = true;
    b.addEventListener('click', function () {
      st.page = target;
      render();
      // The pager was rebuilt: put keyboard focus back on the same control
      // (or the current page when that control is now disabled).
      var again = opts.ariaLabel && pager.querySelector('[aria-label="' + opts.ariaLabel + '"]');
      if (!again || again.disabled) again = pager.querySelector('[aria-current="page"]');
      if (again) again.focus({ preventScroll: true });
      table.scrollIntoView({ behavior: 'smooth', block: 'start' });
    });
    return b;
  }

  function renderPager(pg) {
    pager.innerHTML = '';
    if (pg.pages <= 1) return;
    pager.appendChild(pageControl('‹ Prev', pg.page - 1,
      { disabled: pg.page === 1, ariaLabel: 'Previous page' }));
    TF.pageWindow(pg.page, pg.pages).forEach(function (n) {
      if (n === '…') {
        var gap = document.createElement('span');
        gap.className = 'gap';
        gap.textContent = '…';
        pager.appendChild(gap);
      } else {
        pager.appendChild(pageControl(String(n), n,
          { current: n === pg.page, ariaLabel: 'Page ' + n }));
      }
    });
    pager.appendChild(pageControl('Next ›', pg.page + 1,
      { disabled: pg.page === pg.pages, ariaLabel: 'Next page' }));
  }

  function render() {
    var hits = rows.filter(function (r) { return TF.matches(r, st); });
    var pg = TF.paginate(hits.length, st.per, st.page);
    st.page = pg.page;
    rows.forEach(function (r) { r.el.style.display = 'none'; });
    hits.slice(pg.start, pg.end).forEach(function (r) { r.el.style.display = ''; });

    var active = isActive();
    countEl.textContent = hits.length
      ? 'Showing ' + (pg.start + 1) + '–' + pg.end + ' of ' + hits.length +
        (active ? ' matching packages (' + total + ' total)' : ' packages')
      : 'No matching packages';
    emptyEl.hidden = hits.length !== 0;
    table.style.display = hits.length ? '' : 'none';
    clearBtn.hidden = !active;

    var counts = TF.facetCounts(rows, st);
    chips.forEach(function (c) {
      var n = counts[c.getAttribute('data-group')][c.getAttribute('data-value')];
      c.querySelector('.n').textContent = n;
      c.disabled = n === 0 && c.getAttribute('aria-pressed') !== 'true';
    });

    renderPager(pg);
    var qs = TF.toQuery(st);
    history.replaceState(null, '', location.pathname + (qs ? '?' + qs : '') + location.hash);
  }

  function refilter() {
    st.page = 1;
    render();
  }

  function clearAll() {
    input.value = '';
    st.q = '';
    GROUP_NAMES.forEach(function (g) { st.sel[g] = []; });
    chips.forEach(function (c) { c.setAttribute('aria-pressed', 'false'); });
    refilter();
  }

  chips.forEach(function (c) {
    c.addEventListener('click', function () {
      var g = c.getAttribute('data-group');
      var v = c.getAttribute('data-value');
      var on = c.getAttribute('aria-pressed') !== 'true';
      c.setAttribute('aria-pressed', String(on));
      st.sel[g] = TF.GROUPS[g].filter(function (x) {
        return x === v ? on : st.sel[g].indexOf(x) !== -1;
      });
      refilter();
    });
  });
  input.addEventListener('input', function () {
    st.q = input.value.trim();
    refilter();
  });
  perSel.addEventListener('change', function () {
    st.per = perSel.value;
    refilter();
  });
  clearBtn.addEventListener('click', clearAll);
  document.getElementById('empty-clear').addEventListener('click', clearAll);

  if (help) {
    document.addEventListener('keydown', function (ev) {
      if (ev.key === 'Escape' && help.open) {
        help.open = false;
        help.querySelector('summary').focus();
      }
    });
    document.addEventListener('click', function (ev) {
      if (help.open && !help.contains(ev.target)) help.open = false;
    });
  }

  render();
})();
</script>
"""


CVE_VISIBLE = 5


def cve_links_html(cves, visible=CVE_VISIBLE):
    """The Advisory cell's "N CVE: …" fragment; links past `visible` are
    tucked into a <details> so long lists stay short (works without JS)."""
    import html as _html

    links = [
        f'<a href="https://security-tracker.debian.org/tracker/{_html.escape(c["id"])}" '
        f'target="_blank">{_html.escape(c["id"])}</a>'
        for c in cves
    ]
    out = f'{len(cves)} CVE: ' + ", ".join(links[:visible])
    if len(links) > visible:
        out += (f' <details class="cve-rest"><summary>+{len(links) - visible} more</summary>, '
                + ", ".join(links[visible:]) + '</details>')
    return out


SEV_FILTERS = (("critical", "Critical"), ("high", "High"), ("medium", "Medium"),
               ("low", "Low"), ("unknown", "Unknown"))
DSA_FILTERS = (("has", "Has DSA"), ("none", "No DSA"))
STATE_HELP = {
    "fixable_now": "The BlankOn archive already has the Debian sid fix; <code>apt upgrade</code> resolves it.",
    "needs_sync": "Debian sid has a fix, but the BlankOn archive has not caught up to it yet.",
    "no_fix": "Debian sid has no fixed package yet (the CVE is open or undetermined).",
}


def filter_panel_html(facets, image_mode, show_dsa):
    """The filter panel above the report table.

    `facets` holds one {"sev", "state", "dsa"} dict per row. Chip counts are
    the unfiltered totals; the filter script keeps them live. Chips start
    disabled so that, without JavaScript, they read as plain count badges.
    """
    def chip_row(group, label, options, with_cls=True, extra=""):
        chips = []
        for value, text in options:
            n = sum(1 for fc in facets if fc[group] == value)
            cls = f"chip {value}" if with_cls else "chip"
            chips.append(
                f'<button type="button" class="{cls}" data-group="{group}" data-value="{value}" '
                f'aria-pressed="false" disabled>{text} <span class="n">{n}</span></button>'
            )
        return (f'\n    <div class="fp-row" role="group" aria-labelledby="lbl-{group}">'
                f'\n      <span class="fp-label" id="lbl-{group}">{label}</span>'
                f'\n      <div class="chips">{"".join(chips)}{extra}</div>'
                f'\n    </div>')

    rows = chip_row("sev", "Severity", SEV_FILTERS)
    if image_mode:
        help_items = "".join(
            f'<dt><span class="dot {k}"></span>{STATE_LABELS[k]}</dt><dd>{STATE_HELP[k]}</dd>'
            for k in STATE_ORDER
        )
        help_html = (f'<details class="fp-help"><summary>What do these mean?</summary>'
                     f'<dl class="fp-help-list">{help_items}</dl></details>')
        rows += chip_row("state", "Status", [(k, STATE_LABELS[k]) for k in STATE_ORDER],
                         extra=help_html)
    if show_dsa:
        rows += chip_row("dsa", "DSA", DSA_FILTERS, with_cls=False)
    sort_note = "Sorted by severity, then status" if image_mode else "Sorted by severity"
    return f"""
  <div class="filter-panel">
    <div class="fp-row fp-search">
      <input type="search" id="filter-pkg" placeholder="Search package…" aria-label="Search package">
    </div>{rows}
    <div class="fp-foot">
      <span id="result-count" aria-live="polite"></span>
      <span class="sort-note">{sort_note}</span>
      <label class="per-page">Rows per page
        <select id="per-page">
          <option value="25">25</option>
          <option value="50" selected>50</option>
          <option value="100">100</option>
          <option value="all">All</option>
        </select>
      </label>
      <button type="button" id="filter-clear" class="linkish" hidden>Clear all filters</button>
    </div>
  </div>"""


def write_html_report(findings, html_dir, repo_url, dsa_map=None, dsa_announce=None, dsa_dates=None, failures=None):
    import html as _html

    def e(s):
        return _html.escape(str(s))

    def finding_date_info(f):
        """Return (date_str, source) for a finding: latest DSA date ('dsa'),
        else latest NVD published ('nvd'), or (None, None)."""
        if dsa_dates:
            dsas = []
            for c in f.get("cves", []):
                d = (dsa_map or {}).get(c["id"])
                if d and dsa_dates.get(d):
                    dsas.append(dsa_dates[d])
            if dsas:
                return max(dsas), "dsa"
        dates = [c.get("published") for c in f.get("cves", []) if c.get("published")]
        if dates:
            return max(dates).split("T")[0], "nvd"
        return None, None

    show_dsa = dsa_map is not None
    image_mode = any("image_version" in f for f in findings)
    generated_at = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")

    rows = []
    facets = []
    for f in sorted(findings, key=report_sort_key):
        desc = f["cves"][0]["description"] if f["cves"] else ""
        desc = desc if len(desc) <= 240 else desc[:240] + "…"

        rel_rows = "".join(
            f'<tr><td>{e(r["release"])}</td><td>{e(r["version"])}</td></tr>'
            for r in f.get("stable_releases", [])
        )
        rel_table = (
            f'<table class="inner"><tr><th>Release</th><th>Version</th></tr>{rel_rows}</table>'
        )

        sev = f.get("severity")
        sev_key = sev.lower() if sev else "unknown"
        sev_cls = f"sev-{sev_key}" if sev else ""
        sev_cell = f'<td class="{sev_cls}" data-label="Severity">{e(sev) if sev else "—"}</td>'

        state = f.get("state")
        state_cell = ""
        state_attr = ""
        if image_mode:
            state_attr = f' data-state="{e(state)}"'
            label = STATE_LABELS.get(state, state or "—")
            state_cell = f'<td class="state-{e(state)}" data-label="Status">{e(label)}</td>'

        fixed_version = f.get("fixed_version")
        fixed_cell = (f'<td class="ver-fix" data-label="Debian sid fix">{e(fixed_version)}</td>'
                      if fixed_version else '<td data-label="Debian sid fix">—</td>')
        if image_mode:
            image_version = f.get("image_version") or "—"
            archive_version = f.get("archive_version") or "—"
            version_cells = (
                f'<td class="ver-our" data-label="Image version">{e(image_version)}</td>'
                f'<td data-label="Archive version">{e(archive_version)}</td>'
            )
        else:
            version_cells = (f'<td class="ver-our" data-label="Archive version">'
                             f'{e(f.get("our_version") or "—")}</td>')

        dsa_ids = []
        for c in f["cves"]:
            d = (dsa_map or {}).get(c["id"])
            if d and d not in dsa_ids:
                dsa_ids.append(d)
        dsa_attr = " ".join(dsa_ids)

        # Advisory cell: date context + DSA lines (if any) above the CVE list.
        date_str, date_src = finding_date_info(f)
        adv_parts = []
        if date_str:
            label = "DSA date" if date_src == "dsa" else "CVE published"
            adv_parts.append(f'{label}: {date_str}')
        if show_dsa and dsa_ids:
            for d in dsa_ids:
                ann = (dsa_announce or {}).get(d)
                label = f'<a href="{e(ann)}" target="_blank">{e(d)}</a>' if ann else e(d)
                tracker = f'<a href="https://security-tracker.debian.org/tracker/{e(d)}" target="_blank">Tracker</a>'
                adv_parts.append(f'{label} | {tracker}')
        adv_parts.append(cve_links_html(f["cves"]))
        advisory_cell = f'<td class="cve-list" data-label="Advisory">{"<br>".join(adv_parts)}</td>'

        # Details cell: fixed-in-stable-releases table + description.
        details_cell = f'<td data-label="Details">{rel_table}<div class="cve-list">{e(desc)}</div></td>'

        facets.append({"sev": sev_key, "state": state, "dsa": "has" if dsa_ids else "none"})
        rows.append(f"""
        <tr data-pkg="{e(f['package'].lower())}" data-sev="{sev_key}" data-dsa="{e(dsa_attr)}"{state_attr}>
          <td data-label="Package">{e(f['package'])}</td>
          {state_cell}
          {sev_cell}
          {version_cells}
          {fixed_cell}
          {advisory_cell}
          {details_cell}
        </tr>""")

    count = len(findings)
    if image_mode:
        summary = (f"{count} source package(s) shipped in this image have security findings."
                   if count else "No security findings in the packages shipped in this image.")
    else:
        summary = (f"{count} source package(s) in the archive are behind Debian sid."
                   if count else "All source packages are up to date with Debian sid.")

    filters_html = filter_panel_html(facets, image_mode, show_dsa) if count else ""

    # Fetches that never came back, so the reader knows the table above may be
    # missing advisories or versions.
    seen_failures = {}
    for fail in failures or []:
        key = (fail["url"], fail["error"])
        if key in seen_failures:
            seen_failures[key]["occurrences"] += 1
        else:
            seen_failures[key] = dict(fail, occurrences=1)

    fail_rows = []
    for fail in seen_failures.values():
        tries = f'{fail["attempts"]} attempt(s)'
        if fail["occurrences"] > 1:
            tries += f' × {fail["occurrences"]} run(s)'
        fail_rows.append(
            f'<tr>'
            f'<td data-label="Time">{e(fail["time"])}</td>'
            f'<td class="url" data-label="URL">'
            f'<a href="{e(fail["url"])}" target="_blank">{e(fail["url"])}</a></td>'
            f'<td data-label="Tried">{e(tries)}</td>'
            f'<td class="err" data-label="Error">{e(fail["error"])}</td>'
            f'</tr>'
        )

    if fail_rows:
        failures_html = f"""
  <section class="failures">
    <h2>Failed fetches ({len(fail_rows)})</h2>
    <p class="note">These pages could not be retrieved, even after retrying,
       so the report above may be incomplete.</p>
    <table class="report">
      <thead>
        <tr><th>Time</th><th>URL</th><th>Tried</th><th>Error</th></tr>
      </thead>
      <tbody>
        {''.join(fail_rows)}
      </tbody>
    </table>
  </section>"""
    else:
        failures_html = ""

    if image_mode:
        table_header = ("<th>Package</th><th>Status</th><th>Severity</th>"
                        "<th>Image version</th><th>Archive version</th>"
                        "<th>Debian sid fix</th><th>Advisory</th><th>Details</th>")
    else:
        table_header = ("<th>Package</th><th>Severity</th><th>Archive version</th>"
                        "<th>Debian sid fix</th><th>Advisory</th><th>Details</th>")

    page = f"""<!DOCTYPE html>
<html lang="en" class="no-js">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="light dark">
  <title>BlankOn Linux Security Report</title>
  <style>{PAGE_STYLE}</style>
</head>
<body>
{NAV_HTML}
<main>
  <h1>BlankOn Linux Security Report</h1>
  <div class="meta">
    Repository: <a href="{e(repo_url)}" target="_blank">{e(repo_url)}</a>
    &nbsp;|&nbsp; Upstream: <a href="{e(TRACKER_URL)}" target="_blank">Tracker</a>
 &nbsp;|&nbsp; <a href="{e(DSA_URL)}" target="_blank">DSA</a>
    &nbsp;|&nbsp; Generated: {e(generated_at)}
  </div>
  <div class="summary {"bad" if count else "ok"}">{e(summary)}</div>
  {filters_html}
  {"" if not count else f'''
  <table id="report" class="report">
    <thead>
      <tr>{table_header}</tr>
    </thead>
    <tbody>{''.join(rows)}</tbody>
  </table>
  <p id="empty-state" class="empty" hidden>No packages match these filters.
    <button type="button" class="linkish" id="empty-clear">Clear all filters</button></p>
  <nav id="pager" class="pager" aria-label="Pages"></nav>'''}
  {failures_html}
  <footer>
    Source code: <a href="{e(SOURCE_URL)}" target="_blank">{e(SOURCE_URL)}</a>
  </footer>
</main>
{FILTER_SCRIPT}
<script>{NAV_SCRIPT}</script>
</body>
</html>
"""
    os.makedirs(html_dir, exist_ok=True)
    out_path = os.path.join(html_dir, "index.html")
    with open(out_path, "w") as fh:
        fh.write(page)
    print(f"HTML report written to {out_path}", file=sys.stderr)


# ── entry point ───────────────────────────────────────────────────────────────

def main():
    repo_url = None
    output = None
    html_dir = None
    image_packages = None
    no_cache = False
    no_nvd = False
    no_dsa = False
    min_severity = None

    for arg in sys.argv[1:]:
        if arg.startswith("--repo=") or arg.startswith("--repository="):
            repo_url = arg.split("=", 1)[1]
        elif arg.startswith("--image-packages="):
            if image_packages:
                print("Error: --image-packages can only be given once per run.",
                      file=sys.stderr)
                sys.exit(1)
            image_packages = arg.split("=", 1)[1]
        elif arg.startswith("--output="):
            output = arg.split("=", 1)[1]
        elif arg.startswith("--html="):
            html_dir = arg.split("=", 1)[1]
        elif arg == "--no-cache":
            no_cache = True
        elif arg == "--no-nvd":
            no_nvd = True
        elif arg == "--no-dsa":
            no_dsa = True
        elif arg.startswith("--min-severity="):
            min_severity = arg.split("=", 1)[1].lower()

    if not repo_url:
        print("Error: --repo=/url or --repository=/url is required", file=sys.stderr)
        sys.exit(1)

    tracker = load_tracker(no_cache=no_cache)

    if image_packages:
        archive_index, binary_index = build_archive_indexes(repo_url)
        manifest = load_image_manifest(image_packages)
        print(f"Loaded {len(manifest)} binary packages from {image_packages}", file=sys.stderr)
        image_index, unmapped = build_image_source_index(
            manifest, binary_index, archive_index)
        print(f"  Mapped them to {len(image_index)} source packages "
              f"({len(unmapped)} binary package(s) had no source mapping).", file=sys.stderr)
        if unmapped:
            print(f"  Unmapped: {', '.join(sorted(unmapped)[:10])}"
                  f"{' …' if len(unmapped) > 10 else ''}", file=sys.stderr)

        print("Evaluating image packages ...", file=sys.stderr)
        findings = build_image_findings(image_index, archive_index, tracker)

        counts = {state: 0 for state in STATE_LABELS}
        for f in findings:
            counts[f["state"]] = counts.get(f["state"], 0) + 1
        print(f"{counts['fixable_now']} fixable_now / "
              f"{counts['needs_sync']} needs_sync / "
              f"{counts['no_fix']} no_fix", file=sys.stderr)
    else:
        package_index = build_package_index(repo_url)
        print("Evaluating packages ...", file=sys.stderr)
        findings = evaluate(package_index, tracker)

    if no_dsa:
        dsa_map = None
        dsa_announce = None
        dsa_dates = None
    else:
        dsa_map, dsa_dates = load_dsa_map(no_cache=no_cache)
        dsa_announce = load_dsa_announce(no_cache=no_cache)

    if not no_nvd:
        enrich_nvd(findings, no_cache=no_cache)

    if min_severity:
        min_rank = SEVERITY_RANK.get(min_severity)
        if min_rank is None:
            print(f"Error: invalid --min-severity '{min_severity}' (use critical/high/medium/low)", file=sys.stderr)
            sys.exit(1)
        findings = [
            f for f in findings
            if f.get("severity") and SEVERITY_RANK.get(f["severity"].lower(), 0) >= min_rank
        ]

    if output:
        with open(output, "w") as f:
            json.dump(findings, f, indent=2)
        print(f"Findings written to {output}", file=sys.stderr)

    if not findings:
        print("No vulnerable packages found.", file=sys.stderr)
        if html_dir:
            write_html_report(findings, html_dir, repo_url, dsa_map=dsa_map, dsa_announce=dsa_announce, dsa_dates=dsa_dates, failures=FETCH_FAILURES)
        report_fetch_failures()
        sys.exit(0)

    if image_packages:
        print(f"Found {len(findings)} source package(s) with security findings in the image:\n",
              file=sys.stderr)
        for f in findings:
            print(f"  {f['package']} [{f['state']}]: image {f['image_version']} "
                  f"-> archive {f['archive_version'] or '—'} "
                  f"(fix {f['fixed_version'] or '—'}, {len(f['cves'])} CVE)")
    else:
        print(f"Found {len(findings)} source package(s) in the archive behind Debian sid:\n",
              file=sys.stderr)
        for f in findings:
            print(f"  {f['package']}: {f['our_version']} -> {f['fixed_version']} ({len(f['cves'])} CVE)")

    if html_dir:
        write_html_report(findings, html_dir, repo_url, dsa_map=dsa_map, dsa_announce=dsa_announce, dsa_dates=dsa_dates, failures=FETCH_FAILURES)

    report_fetch_failures()


if __name__ == "__main__":
    main()
