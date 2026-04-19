#!/usr/bin/env python3
"""
HackHelix CLI — Local vulnerability scanner for Node.js projects.

Usage:
    python cli.py check                  Scan the current directory once
    python cli.py check /path/to/project Scan a specific directory once
    python cli.py watch                 Watch current directory for changes
    python cli.py watch /path/to/project Watch a specific directory for changes
"""

import sys
import os
import json
import time
import hashlib
import re
import threading
import requests
from pathlib import Path
from packaging.version import Version, InvalidVersion

# Force UTF-8 on Windows console
if sys.platform == "win32":
    os.system("")  # Enable ANSI escape codes on Windows
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

# ── Config ─────────────────────────────────────────────────────────────────────

OSV_URL = "https://api.osv.dev/v1/query"
SEVERITY_WEIGHT = {"CRITICAL": 1.0, "HIGH": 0.8, "MEDIUM": 0.5, "LOW": 0.2}
SEVERITY_CVSS   = {"CRITICAL": 9.5, "HIGH": 7.5, "MEDIUM": 5.0, "LOW": 2.5}

# ── ANSI Colors ────────────────────────────────────────────────────────────────

class C:
    RESET   = "\033[0m"
    BOLD    = "\033[1m"
    DIM     = "\033[2m"
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    BLUE    = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"
    BG_RED  = "\033[41m"
    BG_GREEN = "\033[42m"
    BG_YELLOW = "\033[43m"


def banner():
    print(f"""
{C.CYAN}{C.BOLD}  +---------------------------------------------------+
  |           *  H A C K H E L I X   C L I           |
  |         Local Vulnerability Scanner v1.0          |
  +---------------------------------------------------+{C.RESET}
""")


# ── Local dependency reader ────────────────────────────────────────────────────

def find_package_jsons(root_dir):
    """Recursively find all package.json files, skipping node_modules."""
    results = []
    for dirpath, dirnames, filenames in os.walk(root_dir):
        # Skip node_modules, .git, etc.
        dirnames[:] = [d for d in dirnames if d not in ("node_modules", ".git", ".next", "dist", "build")]
        if "package.json" in filenames:
            results.append(os.path.join(dirpath, "package.json"))
    return results


def read_local_deps(root_dir):
    """Read all dependencies from local package.json files."""
    pkg_files = find_package_jsons(root_dir)
    if not pkg_files:
        return {}, []

    all_deps = {}
    found_files = []
    for pf in pkg_files:
        try:
            with open(pf, "r", encoding="utf-8") as f:
                data = json.load(f)
            deps = {**data.get("dependencies", {}), **data.get("devDependencies", {})}
            for k, v in deps.items():
                all_deps[k] = v
            found_files.append(os.path.relpath(pf, root_dir))
        except (json.JSONDecodeError, IOError):
            pass
    return all_deps, found_files


# ── OSV query ──────────────────────────────────────────────────────────────────

def fetch_osv(package_name):
    try:
        res = requests.post(OSV_URL, json={"package": {"name": package_name, "ecosystem": "npm"}}, timeout=10)
        return res.json().get("vulns", [])
    except Exception:
        return []


# ── Risk scoring ───────────────────────────────────────────────────────────────

def _is_affected(installed, affected_list):
    try:
        ver = Version(installed.lstrip("^~>=<! "))
    except InvalidVersion:
        return True

    for entry in (affected_list or []):
        for r in entry.get("ranges", []):
            if r.get("type") not in ("SEMVER", "ECOSYSTEM"):
                continue
            introduced = fixed = None
            for event in r.get("events", []):
                if "introduced" in event: introduced = event["introduced"]
                if "fixed" in event:      fixed = event["fixed"]
            try:
                ok = not introduced or introduced == "0" or ver >= Version(introduced)
                if fixed: ok = ok and ver < Version(fixed)
                if ok: return True
            except InvalidVersion:
                return True
    return False


def risk_score(cvss, severity, installed, affected):
    if not _is_affected(installed, affected):
        return None
    base = cvss if cvss else SEVERITY_CVSS.get((severity or "").upper(), 5.0)
    mult = SEVERITY_WEIGHT.get((severity or "").upper(), 0.5)
    return round(min(base * mult, 10.0), 2)


# ── Local import finder ───────────────────────────────────────────────────────

def find_local_usage(root_dir, package_name):
    """Search local JS/TS files for import/require of the given package."""
    pattern = re.compile(rf"""['\"]{re.escape(package_name)}['\"]""")
    for dirpath, dirnames, filenames in os.walk(root_dir):
        dirnames[:] = [d for d in dirnames if d not in ("node_modules", ".git", ".next", "dist", "build")]
        for fname in filenames:
            if not fname.endswith((".js", ".jsx", ".ts", ".tsx")):
                continue
            fpath = os.path.join(dirpath, fname)
            try:
                with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                    for idx, line in enumerate(f, 1):
                        if ("import " in line or "require(" in line) and pattern.search(line):
                            return os.path.relpath(fpath, root_dir), idx
            except IOError:
                pass
    return None, None


# ── Core scan ──────────────────────────────────────────────────────────────────

def scan_local(root_dir):
    """Scan a local directory for vulnerable npm dependencies."""
    deps, pkg_files = read_local_deps(root_dir)
    if not deps:
        return [], pkg_files, 0

    hits = []
    total = len(deps)

    for i, (pkg_name, version) in enumerate(deps.items(), 1):
        # Progress indicator
        pct = int(i / total * 100)
        bar_len = 30
        filled = int(bar_len * i / total)
        bar = "#" * filled + "." * (bar_len - filled)
        print(f"\r  {C.DIM}Scanning{C.RESET} [{C.CYAN}{bar}{C.RESET}] {pct}% - {pkg_name}{' ' * 20}", end="", flush=True)

        for vuln in fetch_osv(pkg_name):
            aliases = vuln.get("aliases", [])
            vuln_id = next((a for a in aliases if a.startswith("CVE-")), vuln.get("id", ""))
            sev     = vuln.get("database_specific", {}).get("severity", "") or ""
            cvss    = None
            for s in vuln.get("severity", []):
                if s.get("type") == "CVSS_V3" and s.get("score"):
                    try:
                        cvss = float(s["score"])
                        break
                    except ValueError:
                        pass

            score = risk_score(cvss, sev, version, vuln.get("affected"))
            if score is None:
                continue

            # Extract fixed version
            fixed_version = None
            for entry in vuln.get("affected", []):
                for r in entry.get("ranges", []):
                    for event in r.get("events", []):
                        if "fixed" in event:
                            fixed_version = event["fixed"]
                            break
                    if fixed_version: break
                if fixed_version: break

            # Find local usage
            affected_file, line_number = find_local_usage(root_dir, pkg_name)

            # Generate recommendation
            if fixed_version:
                recommendation = f"Upgrade to {pkg_name}@{fixed_version}"
            else:
                recommendation = f"Consider removing or replacing {pkg_name}"

            summary_text = (vuln.get("summary") or "").lower()
            if "prototype pollution" in summary_text:
                risk_impact = "Prototype Pollution"
            elif "xss" in summary_text or "cross-site scripting" in summary_text:
                risk_impact = "Cross-Site Scripting"
            elif "redos" in summary_text or "regular expression" in summary_text:
                risk_impact = "ReDoS"
            elif "sql injection" in summary_text:
                risk_impact = "SQL Injection"
            elif "path traversal" in summary_text:
                risk_impact = "Path Traversal"
            else:
                risk_impact = sev.title() if sev else "Unknown"

            hits.append({
                "package_name":      pkg_name,
                "installed_version": version,
                "vuln_id":           vuln_id,
                "severity":          sev.upper() if sev else None,
                "cvss":              cvss,
                "risk_score":        score,
                "summary":           vuln.get("summary"),
                "fixed_version":     fixed_version,
                "recommendation":    recommendation,
                "risk_impact":       risk_impact,
                "affected_file":     affected_file,
                "line_number":       line_number,
            })

    # Clear progress bar
    print(f"\r{' ' * 80}\r", end="")

    hits.sort(key=lambda h: h["risk_score"], reverse=True)
    return hits, pkg_files, len(deps)


# ── Pretty print ───────────────────────────────────────────────────────────────

def severity_color(sev):
    s = (sev or "").upper()
    if s == "CRITICAL": return C.BG_RED + C.WHITE
    if s == "HIGH":     return C.RED
    if s == "MEDIUM":   return C.YELLOW
    if s == "LOW":      return C.BLUE
    return C.DIM


def print_results(hits, pkg_files, dep_count, root_dir, elapsed=None):
    abs_path = os.path.abspath(root_dir)
    print(f"  {C.DIM}Directory:{C.RESET}  {C.WHITE}{abs_path}{C.RESET}")
    print(f"  {C.DIM}Manifests:{C.RESET}  {', '.join(pkg_files) if pkg_files else 'None found'}")
    print(f"  {C.DIM}Packages:{C.RESET}   {dep_count} dependencies scanned")
    if elapsed:
        print(f"  {C.DIM}Duration:{C.RESET}   {elapsed:.1f}s")
    print()

    if not hits:
        print(f"  {C.GREEN}{C.BOLD}[OK] No vulnerabilities found. Your dependencies are clean.{C.RESET}")
        print()
        return

    # Summary counts
    crit = sum(1 for h in hits if (h["severity"] or "").upper() == "CRITICAL")
    high = sum(1 for h in hits if (h["severity"] or "").upper() == "HIGH")
    med  = sum(1 for h in hits if (h["severity"] or "").upper() == "MEDIUM")
    low  = sum(1 for h in hits if (h["severity"] or "").upper() == "LOW")

    print(f"  {C.RED}{C.BOLD}[!] {len(hits)} vulnerabilities found{C.RESET}")
    parts = []
    if crit: parts.append(f"{C.BG_RED}{C.WHITE} {crit} CRITICAL {C.RESET}")
    if high: parts.append(f"{C.RED}{high} High{C.RESET}")
    if med:  parts.append(f"{C.YELLOW}{med} Medium{C.RESET}")
    if low:  parts.append(f"{C.BLUE}{low} Low{C.RESET}")
    print(f"  {' | '.join(parts)}")
    print()

    # Detailed table
    print(f"  {C.DIM}{'-' * 76}{C.RESET}")
    for i, h in enumerate(hits):
        sc = severity_color(h["severity"])
        risk_str = f"{h['risk_score']}/10"

        print(f"  {sc}{C.BOLD} {(h['severity'] or 'N/A'):>8} {C.RESET}  {C.WHITE}{C.BOLD}{h['package_name']}{C.RESET} {C.DIM}@{h['installed_version']}{C.RESET}")
        print(f"             {C.DIM}CVE:{C.RESET} {h['vuln_id'] or '-'}  {C.DIM}Risk:{C.RESET} {severity_color(h['severity'])}{risk_str}{C.RESET}  {C.DIM}Impact:{C.RESET} {h['risk_impact']}")

        if h["affected_file"]:
            print(f"             {C.DIM}Found at:{C.RESET} {C.CYAN}{h['affected_file']}:{h['line_number']}{C.RESET}")

        # Recommendation with version info
        if h["fixed_version"]:
            print(f"             {C.GREEN}{C.BOLD}-> Upgrade to {h['package_name']}@{h['fixed_version']}{C.RESET}")
        else:
            print(f"             {C.YELLOW}-> {h['recommendation']}{C.RESET}")

        if h.get("summary"):
            summary = h["summary"][:90] + "..." if len(h["summary"] or "") > 90 else h["summary"]
            print(f"             {C.DIM}{summary}{C.RESET}")

        print(f"  {C.DIM}{'-' * 76}{C.RESET}")

    print()

    # Quick-fix commands
    upgradable = [h for h in hits if h["fixed_version"]]
    if upgradable:
        # Deduplicate by package name, keep highest-fix
        seen = {}
        for h in upgradable:
            pkg = h["package_name"]
            if pkg not in seen:
                seen[pkg] = h["fixed_version"]
            else:
                try:
                    if Version(h["fixed_version"]) > Version(seen[pkg]):
                        seen[pkg] = h["fixed_version"]
                except InvalidVersion:
                    pass

        print(f"  {C.WHITE}{C.BOLD}Quick Fix - Run this command:{C.RESET}")
        print()
        install_args = " ".join(f"{pkg}@{ver}" for pkg, ver in seen.items())
        print(f"    {C.CYAN}npm install {install_args}{C.RESET}")
        print()


# ── File hash for change detection ─────────────────────────────────────────────

def get_dir_hash(root_dir):
    """Hash all package.json + lock files to detect dependency changes."""
    hasher = hashlib.md5()
    targets = ("package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml")
    for dirpath, dirnames, filenames in os.walk(root_dir):
        dirnames[:] = [d for d in dirnames if d not in ("node_modules", ".git", ".next", "dist", "build")]
        for fname in filenames:
            if fname in targets:
                fpath = os.path.join(dirpath, fname)
                try:
                    with open(fpath, "rb") as f:
                        hasher.update(f.read())
                except IOError:
                    pass
    return hasher.hexdigest()


# ── Watch mode ─────────────────────────────────────────────────────────────────

def watch_mode(root_dir):
    """Poll for dependency file changes and re-scan when detected."""
    abs_path = os.path.abspath(root_dir)
    print(f"  {C.CYAN}{C.BOLD}[*] Watch Mode Active{C.RESET}")
    print(f"  {C.DIM}Monitoring:{C.RESET} {C.WHITE}{abs_path}{C.RESET}")
    print(f"  {C.DIM}Watching:{C.RESET}   package.json, package-lock.json, yarn.lock")
    print(f"  {C.DIM}Press Ctrl+C to stop{C.RESET}")
    print()

    # Initial scan
    print(f"  {C.MAGENTA}{'=' * 60}{C.RESET}")
    print(f"  {C.WHITE}{C.BOLD}Initial Scan{C.RESET}  {C.DIM}{time.strftime('%H:%M:%S')}{C.RESET}")
    print(f"  {C.MAGENTA}{'=' * 60}{C.RESET}")
    print()

    start = time.time()
    hits, pkg_files, dep_count = scan_local(root_dir)
    print_results(hits, pkg_files, dep_count, root_dir, time.time() - start)

    last_hash = get_dir_hash(root_dir)
    last_vuln_count = len(hits)

    try:
        while True:
            time.sleep(2)  # Poll every 2 seconds
            current_hash = get_dir_hash(root_dir)

            if current_hash != last_hash:
                last_hash = current_hash
                print(f"\n  {C.MAGENTA}{'=' * 60}{C.RESET}")
                print(f"  {C.YELLOW}{C.BOLD}>> Change Detected{C.RESET}  {C.DIM}{time.strftime('%H:%M:%S')}{C.RESET}")
                print(f"  {C.MAGENTA}{'=' * 60}{C.RESET}")
                print()

                start = time.time()
                hits, pkg_files, dep_count = scan_local(root_dir)
                print_results(hits, pkg_files, dep_count, root_dir, time.time() - start)

                # Alert if new vulnerabilities appeared
                if len(hits) > last_vuln_count:
                    new_count = len(hits) - last_vuln_count
                    print(f"  {C.BG_RED}{C.WHITE}{C.BOLD} [!] ALERT: {new_count} NEW VULNERABILITIES DETECTED {C.RESET}")
                    print(f"  {C.RED}New vulnerable dependencies were introduced in the latest change.{C.RESET}")
                    print()

                    # Print just the critical/high ones prominently
                    critical_hits = [h for h in hits if (h["severity"] or "").upper() in ("CRITICAL", "HIGH")]
                    if critical_hits:
                        print(f"  {C.RED}{C.BOLD}Critical/High Severity Issues:{C.RESET}")
                        for h in critical_hits[:5]:
                            print(f"    {C.RED}*{C.RESET} {C.WHITE}{h['package_name']}{C.RESET} {C.DIM}@{h['installed_version']}{C.RESET} - {h['risk_impact']}")
                            if h["fixed_version"]:
                                print(f"      {C.GREEN}-> Fix: upgrade to @{h['fixed_version']}{C.RESET}")
                        print()
                elif len(hits) < last_vuln_count:
                    fixed_count = last_vuln_count - len(hits)
                    print(f"  {C.BG_GREEN}{C.WHITE}{C.BOLD} [OK] {fixed_count} vulnerabilities fixed! {C.RESET}")
                    print()

                last_vuln_count = len(hits)

    except KeyboardInterrupt:
        print(f"\n\n  {C.DIM}Watch mode stopped.{C.RESET}\n")


# ── Entrypoint ─────────────────────────────────────────────────────────────────

def main():
    banner()

    if len(sys.argv) < 2:
        print(f"  {C.WHITE}Usage:{C.RESET}")
        print(f"    python cli.py {C.CYAN}check{C.RESET} [path]   Scan a directory once")
        print(f"    python cli.py {C.CYAN}watch{C.RESET} [path]   Watch for changes continuously")
        print()
        sys.exit(0)

    mode = sys.argv[1].lower()
    root = sys.argv[2] if len(sys.argv) > 2 else "."

    if not os.path.isdir(root):
        print(f"  {C.RED}Error:{C.RESET} '{root}' is not a valid directory.")
        sys.exit(1)

    if mode == "check":
        start = time.time()
        hits, pkg_files, dep_count = scan_local(root)
        elapsed = time.time() - start
        print_results(hits, pkg_files, dep_count, root, elapsed)

        # Exit code: 1 if vulns found (useful for CI/CD)
        sys.exit(1 if hits else 0)

    elif mode == "watch":
        watch_mode(root)

    else:
        print(f"  {C.RED}Unknown command:{C.RESET} '{mode}'")
        print(f"  Use {C.CYAN}check{C.RESET} or {C.CYAN}watch{C.RESET}")
        sys.exit(1)


if __name__ == "__main__":
    main()
