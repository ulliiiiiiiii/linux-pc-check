#!/usr/bin/env python3
"""Inventory and security check for a Debian or Ubuntu machine. It only reads, it changes nothing.

    linux-pc-check report.txt details.json            full check, PyPI and npm packages checked against OSV
    linux-pc-check report.txt details.json --offline  everything except the OSV lookup

What it looks at:
- packages: broken states, held packages, APT sources and keys, packages that no configured source offers, and
  pending security updates;
- software outside APT: /usr/local, /opt, ~/.local/bin, Flatpak, Snap, global npm, uv and pipx tools, AppImages,
  Docker containers;
- every Python virtual environment and npm lock file in your home folder, with dependency checks, and with all
  their package versions looked up in the OSV database (known vulnerabilities and packages reported as malicious);
- places where software starts itself: cron, systemd units, desktop autostart, shell start files, PAM,
  /etc/ld.so.preload;
- special rights: SUID/SGID files, capabilities, programs in system folders that no package owns, executables in
  temporary folders;
- running processes from deleted or hidden files, ports open on all interfaces, SSH keys, kernel modules outside
  the kernel package and browser extensions.

The report lists findings; whether a finding is a problem is for you to judge."""

from __future__ import annotations

import argparse
import fnmatch
import glob
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.request
from collections import defaultdict
from collections.abc import Iterable
from pathlib import Path

__version__ = "0.1.0"
HOME = Path(os.path.expanduser("~"))
ALIASES = (("/usr/bin/", "/bin/"), ("/usr/sbin/", "/sbin/"), ("/usr/lib/", "/lib/"), ("/usr/lib64/", "/lib64/"))
DEBIAN_ARCHIVE = re.compile(r"(^|/)(deb|security|ftp[0-9a-z.]*|httpredir)\.debian\.org|debian\.org/debian"
                            r"|(archive|security|ports)\.ubuntu\.com")
SUSPICIOUS_SHELL = re.compile(r"curl |wget |/dev/tcp|nc -e|bash -i|base64 -d|LD_PRELOAD|PROMPT_COMMAND"
                              r"|eval \"?\$\(")
OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/"
OSV_QUERY = "https://api.osv.dev/v1/query"


def run(cmd: list[str], timeout: float = 180) -> tuple[str, str, int]:
    """(stdout, stderr, exit code); a missing program or a timeout is exit code -1."""
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, errors="replace", check=False)
        return r.stdout.strip(), r.stderr.strip(), r.returncode
    except (OSError, subprocess.TimeoutExpired) as exc:
        return "", f"{type(exc).__name__}: {exc}", -1


def read_lines(path) -> list[str]:
    """The lines of a text file; an unreadable file has none."""
    try:
        return Path(path).read_text(errors="replace").splitlines()
    except OSError:
        return []


def listing(folder) -> list[str]:
    try:
        return sorted(os.listdir(folder))
    except OSError:
        return []


def short(path: str) -> str:
    return path.replace(str(HOME), "~", 1) if path.startswith(str(HOME)) else path


class Report:
    def __init__(self) -> None:
        self.lines: list[str] = []
        self.details: dict = {}

    def section(self, title: str) -> None:
        self.lines.append(f"\n=== {title}")

    def add(self, text: str = "") -> None:
        self.lines.append(str(text))


# ---------------------------------------------------------------- file ownership according to dpkg

class Owners:
    """Which package owns a file, from /var/lib/dpkg/info/*.list, aware of the /bin and /usr/bin merge."""

    def __init__(self, info_dir: str = "/var/lib/dpkg/info") -> None:
        self.owner: dict[str, str] = {}
        for listing in glob.glob(f"{info_dir}/*.list"):
            package = os.path.basename(listing)[:-5]
            for line in read_lines(listing):
                self.owner[line] = package

    def of(self, path: str) -> str | None:
        candidates = {path, os.path.realpath(path)}
        for long, short_ in ALIASES:
            extra = set()
            for p in candidates:
                if p.startswith(long):
                    extra.add(short_ + p[len(long):])
                elif p.startswith(short_):
                    extra.add(long + p[len(short_):])
            candidates |= extra
        return next((self.owner[p] for p in candidates if p in self.owner), None)

    def unowned(self, paths: Iterable[str]) -> list[str]:
        """Files no package owns; links into /etc/alternatives count as owned."""
        out = []
        for p in paths:
            if os.path.islink(p) and os.readlink(p).startswith("/etc/alternatives/"):
                continue
            if self.of(p) is None:
                out.append(p)
        return out


# ---------------------------------------------------------------- parsing helpers (tested on their own)

def packages_index(files: Iterable[str]) -> dict[tuple[str, str], set[str]]:
    """(package, version) -> sources, from APT's downloaded Packages lists."""
    index: dict[tuple[str, str], set[str]] = defaultdict(set)
    for name in files:
        source = os.path.basename(name).split("_dists_")[0].replace("_", "/")
        package = None
        for line in read_lines(name):
            if line.startswith("Package: "):
                package = line[9:].strip()
            elif line.startswith("Version: ") and package:
                index[(package, line[9:].strip())].add(source)
    return index


def npm_packages(lock: dict) -> set[tuple[str, str]]:
    """(name, version) of every installed package in a package-lock.json (lockfile version 2 and 3)."""
    found = set()
    if not isinstance(lock, dict) or not isinstance(lock.get("packages"), dict):
        return found
    for key, entry in lock["packages"].items():
        if "node_modules/" in key and isinstance(entry, dict) and entry.get("version"):
            found.add((key.split("node_modules/")[-1], entry["version"]))
    return found


def fixed_versions(vuln: dict, name: str, ecosystem: str) -> list[str]:
    """The versions that fix an OSV entry for one package."""
    fixes = set()
    for affected in vuln.get("affected", []):
        pkg = affected.get("package", {})
        if pkg.get("ecosystem") == ecosystem and pkg.get("name", "").lower() == name.lower():
            for r in affected.get("ranges", []):
                fixes.update(ev["fixed"] for ev in r.get("events", []) if "fixed" in ev)
    return sorted(fixes)


def open_to_all(local_address: str) -> bool:
    """Does a listening address from `ss` accept connections on every interface?"""
    host = local_address.rsplit(":", 1)[0].strip("[]").split("%")[0]
    if host == "*":
        return True
    try:
        return ipaddress.ip_address(host).is_unspecified
    except ValueError:
        return False


def extension_name(manifest: Path) -> str:
    """A browser extension's name, also when the manifest only points into _locales."""
    try:
        data = json.loads(manifest.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return "?"
    if not isinstance(data, dict):
        return "?"
    name = str(data.get("name", "?"))
    if name.startswith("__MSG_") and name.endswith("__"):
        key = name[6:-2].lower()
        for loc in ("en", "en_US", data.get("default_locale", "en")):
            messages = manifest.parent / "_locales" / loc / "messages.json"
            try:
                table = {k.lower(): v for k, v in json.loads(messages.read_text(encoding="utf-8-sig")).items()}
            except (OSError, ValueError, AttributeError):
                continue
            if isinstance(table.get(key), dict):
                return str(table[key].get("message", name))
    return name


def osv_query(ecosystem: str, packages: list[tuple[str, str]], opener=urllib.request.urlopen) -> dict:
    """(name, version) -> OSV ids, asked in batches of 500."""
    hits = {}
    packages = sorted(packages)
    for start in range(0, len(packages), 500):
        part = packages[start:start + 500]
        body = {"queries": [{"package": {"name": n, "ecosystem": ecosystem}, "version": v} for n, v in part]}
        request = urllib.request.Request(OSV_BATCH, data=json.dumps(body).encode(),
                                         headers={"Content-Type": "application/json"})
        with opener(request, timeout=90) as r:
            answer = json.load(r)
        for key, result in zip(part, answer.get("results", [])):
            ids = [v.get("id", "") for v in result.get("vulns") or [] if v.get("id")]
            token = result.get("next_page_token")
            while token:  # a package with very many entries comes in pages
                body = {"package": {"name": key[0], "ecosystem": ecosystem}, "version": key[1], "page_token": token}
                request = urllib.request.Request(OSV_QUERY, data=json.dumps(body).encode(),
                                                 headers={"Content-Type": "application/json"})
                with opener(request, timeout=90) as r:
                    page = json.load(r)
                ids += [v.get("id", "") for v in page.get("vulns") or [] if v.get("id")]
                token = page.get("next_page_token")
            if ids:
                hits[key] = ids
    return hits


def osv_vuln(vuln_id: str, opener=urllib.request.urlopen) -> dict:
    try:
        with opener(OSV_VULN + vuln_id, timeout=30) as r:
            return json.load(r)
    except (OSError, ValueError):
        return {}


# ---------------------------------------------------------------- the sections

def system(rep: Report) -> None:
    rep.section("System")
    for line in read_lines("/etc/os-release"):
        if line.startswith("PRETTY_NAME="):
            rep.add(line.split("=", 1)[1].strip('"'))
    rep.add("Kernel: " + run(["uname", "-r"])[0])
    rep.add("Kernel taint: " + ("".join(read_lines("/proc/sys/kernel/tainted")).strip() or "unknown"))


def packages(rep: Report, owners: Owners) -> None:
    rep.section("dpkg and APT")
    fields = "-f=${db:Status-Abbrev}\t${Package}\t${Version}\t${Architecture}\t${Maintainer}\n"
    out, _, _ = run(["dpkg-query", "-W", fields])
    rows = [line.split("\t") for line in out.splitlines() if line.count("\t") >= 4]
    installed = [r for r in rows if r[0].strip() == "ii"]
    rep.add(f"Installed packages (ii): {len(installed)}; other states: {len(rows) - len(installed)}")
    for r in rows:
        if r[0].strip() not in ("ii", "rc"):
            rep.add(f"  STATE {r[0].strip()} {r[1]} {r[2]}")
    removed = [r[1] for r in rows if r[0].strip() == "rc"]
    rep.add(f"Removed, configuration left (rc): {len(removed)}" + (f": {', '.join(removed[:12])}" if removed else ""))
    rep.add("dpkg --audit: " + (run(["dpkg", "--audit"])[0] or "no findings"))
    o, e, c = run(["apt-get", "check"])
    rep.add("apt-get check: " + ("no findings" if c == 0 else f"exit {c}: {(o + ' ' + e)[-400:]}"))
    rep.add("Held packages: " + (run(["apt-mark", "showhold"])[0].replace("\n", ", ") or "none"))

    rep.section("APT sources")
    for name in ["/etc/apt/sources.list", *sorted(glob.glob("/etc/apt/sources.list.d/*"))]:
        if os.path.isfile(name):
            lines = [x.strip() for x in read_lines(name) if x.strip() and not x.strip().startswith("#")]
            if lines:
                rep.add(f"{name}  (package: {owners.of(name) or '-'})")
                rep.lines += ["    " + x for x in lines]

    rep.section("APT keys")
    keys = [p for pattern in ("/etc/apt/trusted.gpg", "/etc/apt/trusted.gpg.d/*", "/etc/apt/keyrings/*",
                              "/usr/share/keyrings/*") for p in glob.glob(pattern) if os.path.isfile(p)]
    for p in keys:
        o, _, _ = run(["gpg", "--show-keys", "--with-colons", "--with-fingerprint", p], timeout=30)
        uids = [x.split(":")[9] for x in o.splitlines() if x.startswith("uid:")]
        prints = [x.split(":")[9] for x in o.splitlines() if x.startswith("fpr:")]
        rep.add(f"{p}  (package: {owners.of(p) or 'NONE, added by hand'})")
        rep.add(f"    {'; '.join(uids[:2]) or '?'} | {prints[0] if prints else '?'}")

    rep.section("Where installed packages come from")
    index = packages_index(glob.glob("/var/lib/apt/lists/*_Packages"))
    nowhere, third_party = [], defaultdict(list)
    for r in installed:
        sources = index.get((r[1], r[2]), set())
        if not sources:
            nowhere.append(r)
        elif not any(DEBIAN_ARCHIVE.search(s) for s in sources):
            third_party[", ".join(sorted(sources))].append(f"{r[1]} {r[2]}")
    for source, items in sorted(third_party.items()):
        rep.add(f"From {source}: {len(items)}: {', '.join(items[:15])}{' ...' if len(items) > 15 else ''}")
    rep.add(f"In no configured source (installed by hand, an old version, or its source was removed): {len(nowhere)}")
    rep.lines += [f"    {r[1]} {r[2]} [{r[3]}] {r[4][:60]}" for r in nowhere]
    rep.details["not_in_any_source"] = [r[1:4] for r in nowhere]

    rep.section("Updates according to the local package index")
    newest = max((os.path.getmtime(p) for p in glob.glob("/var/lib/apt/lists/*Release")), default=0)
    rep.add("Package index last updated: " + (run(["date", "-d", f"@{int(newest)}", "+%Y-%m-%d %H:%M"])[0]
                                              if newest else "never"))
    o, _, _ = run(["apt", "list", "--upgradable"])
    upgradable = [x for x in o.splitlines() if "/" in x]
    security = [x for x in upgradable if "-security" in x]
    rep.add(f"Upgradable: {len(upgradable)}, of them from the security archive: {len(security)}")
    rep.lines += ["    " + x for x in security[:25]]
    o, _, c = run(["dpkg-query", "-W", "-f=${Status}", "unattended-upgrades"])
    rep.add("Automatic updates: " + (o if c == 0 and o else "unattended-upgrades not installed"))


def outside_apt(rep: Report, owners: Owners) -> None:
    rep.section("Software outside APT")
    for d in ("/usr/local/bin", "/usr/local/sbin", "/usr/local/lib", "/usr/local/share/applications"):
        if entries := listing(d):
            rep.add(f"{d}: {', '.join(entries[:40])}")
    for d in sorted(glob.glob("/opt/*")):
        rep.add(f"/opt: {d}  (package: {owners.of(d) or 'NONE, installed by hand'})")
    for d in (HOME / ".local/bin", HOME / ".cargo/bin", HOME / "go/bin", HOME / ".local/share/uv/tools",
              HOME / ".local/pipx/venvs", HOME / ".npm-global/bin"):
        if entries := listing(d):
            rep.add(f"{short(str(d))}: {', '.join(entries[:40])}")
    for label, cmd in (("Flatpak", ["flatpak", "list", "--columns=application,origin,version"]),
                       ("Snap", ["snap", "list"]), ("npm global", ["npm", "ls", "-g", "--depth=0"]),
                       ("uv tools", ["uv", "tool", "list"]), ("pipx", ["pipx", "list", "--short"])):
        if shutil.which(cmd[0]):
            rep.add(f"{label}: " + (run(cmd)[0].replace("\n", " | ")[:900] or "empty"))
    found = [str(p) for p in find_files([HOME], "*.AppImage", 4, (".cache", "node_modules", ".git"))]
    if found:
        rep.add("AppImages: " + ", ".join(short(p) for p in found[:20]))
    if shutil.which("docker"):
        o, e, c = run(["docker", "ps", "-a", "--format", "{{.Names}} | {{.Image}} | {{.Status}}"])
        rep.add("Docker containers: " + (o.replace("\n", " || ") or "none" if c == 0 else f"not readable ({e[:120]})"))


def find_files(roots: list[Path], pattern: str, depth: int, skip: tuple[str, ...]) -> list[Path]:
    """Files matching a glob pattern, at most `depth` folders deep, not into the folders named in `skip`."""
    found = []
    for root in roots:
        if not root.is_dir():
            continue
        base = len(root.parts)
        for folder, dirs, files in os.walk(root):
            here = Path(folder)
            dirs[:] = [d for d in dirs if d not in skip and len(here.parts) - base < depth]
            found += [here / f for f in files if fnmatch.fnmatch(f, pattern)]
    return found


def dist_infos(site: Path) -> list[tuple[str, str]]:
    """(name, version) of the packages installed in a site-packages folder, read from their metadata files."""
    found = []
    for meta in sorted(site.glob("*.dist-info/METADATA")):
        name = version = ""
        for line in read_lines(meta)[:40]:
            if line.startswith("Name: ") and not name:
                name = line[6:].strip()
            elif line.startswith("Version: ") and not version:
                version = line[9:].strip()
            if name and version:
                break
        if name and version:
            found.append((name.lower().replace("_", "-"), version))
    return found


def python_envs(rep: Report, pip_check: bool = False) -> dict[tuple[str, str], set[str]]:
    """Package versions come from the metadata files; no environment's Python is run unless pip_check is set,
    because a hostile environment could run code when its interpreter starts."""
    rep.section("Python environments")
    pypi: dict[tuple[str, str], set[str]] = defaultdict(set)
    uv = shutil.which("uv")
    for cfg in sorted(find_files([HOME, Path("/opt")], "pyvenv.cfg", 6, (".cache", "node_modules", ".git"))):
        env, python = cfg.parent, cfg.parent / "bin" / "python"
        if not python.exists():
            rep.add(f"{short(str(env))}: BROKEN, bin/python is missing or points nowhere")
            continue
        found = [pkg for site in env.glob("lib/python3*/site-packages") for pkg in dist_infos(site)]
        for key in found:
            pypi[key].add(str(env))
        verdict = "dependencies not checked (--pip-check runs each environment's Python)"
        if pip_check:
            o, e, c = run([str(python), "-m", "pip", "check"], timeout=120)
            how = "pip check"
            if c != 0 and "No module named pip" in e and uv:
                o, e, c = run([uv, "pip", "check", "--python", str(python)], timeout=120)
                how = "uv pip check"
            if "No module named pip" in e:
                verdict = "dependencies not checkable (neither pip nor uv)"
            elif c == 0:
                verdict = f"dependencies consistent ({how})"
            else:
                verdict = f"DEPENDENCY PROBLEMS ({how}): " + (o or e).replace("\n", " | ")[:500]
        rep.add(f"{short(str(env))}: {len(found)} packages, {verdict}")
    for site in sorted(HOME.glob(".local/lib/python3*/site-packages")):
        found = dist_infos(site)
        rep.add(f"{short(str(site))}: {len(found)} installed with pip --user")
        for key in found:
            pypi[key].add(str(site))
    return pypi


def npm_locks(rep: Report) -> dict[tuple[str, str], set[str]]:
    rep.section("Node and npm")
    npm: dict[tuple[str, str], set[str]] = defaultdict(set)
    for lock in sorted(find_files([HOME], "package-lock.json", 5, ("node_modules", ".cache", ".git"))):
        try:
            found = npm_packages(json.loads(lock.read_text()))
        except (OSError, ValueError):
            continue
        for key in found:
            npm[key].add(str(lock))
        rep.add(f"{short(str(lock))}: {len(found)} package versions")
    rep.add(f"npm package versions in total: {len(npm)}")
    return npm


def osv_check(rep: Report, ecosystems: dict[str, dict[tuple[str, str], set[str]]], opener=urllib.request.urlopen):
    rep.section("OSV database: known vulnerabilities and malicious packages (MAL-...)")
    for ecosystem, found in ecosystems.items():
        if not found:
            continue
        try:
            hits = osv_query(ecosystem, list(found), opener)
        except (OSError, ValueError) as exc:
            rep.add(f"{ecosystem}: OSV not reachable ({exc})")
            continue
        malicious = {k: [i for i in ids if i.startswith("MAL-")] for k, ids in hits.items()}
        malicious = {k: v for k, v in malicious.items() if v}
        rep.add(f"{ecosystem}: {len(found)} package versions checked, {len(hits)} with known vulnerabilities, "
                f"{len(malicious)} reported as MALICIOUS")
        for (name, version), ids in sorted(malicious.items()):
            rep.add(f"    MALICIOUS {name} {version}: {', '.join(ids)} in {', '.join(map(short, sorted(found[(name, version)])))}")
        for (name, version), ids in sorted(hits.items(), key=lambda kv: -len(kv[1]))[:60]:
            fixes = set()
            for vuln_id in ids[:4]:
                fixes.update(fixed_versions(osv_vuln(vuln_id, opener), name, ecosystem))
            places = sorted(found[(name, version)])
            rep.add(f"    {name} {version}: {len(ids)} ({', '.join(ids[:3])}{' ...' if len(ids) > 3 else ''}), "
                    f"fixed in {', '.join(sorted(fixes)[-2:]) or '?'}, in {', '.join(map(short, places[:3]))}"
                    f"{' ...' if len(places) > 3 else ''}")
        rep.details[f"osv_{ecosystem}"] = {f"{n}=={v}": ids for (n, v), ids in hits.items()}


def persistence(rep: Report, owners: Owners) -> None:
    rep.section("Where software starts itself (cron, systemd, autostart, shell, preload)")
    preload = Path("/etc/ld.so.preload")
    rep.add("/etc/ld.so.preload: " + (("; ".join(read_lines(preload)).strip() or "empty") if preload.exists() else
                                       "not present (good)"))
    rep.add("crontab of this user: " + (run(["crontab", "-l"])[0].replace("\n", " | ")[:600] or "none"))
    cron = [p for d in ("/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly")
            for p in glob.glob(d + "/*") if os.path.isfile(p)] + ["/etc/crontab"]
    rep.add("cron files no package owns: " + (", ".join(owners.unowned(cron)) or "none"))
    units = [p for d in ("/etc/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system")
             for p in glob.glob(d + "/*") if os.path.isfile(p) and not os.path.islink(p)
             and p.endswith((".service", ".timer", ".socket", ".path"))]
    for p in owners.unowned(units):
        starts = [x.strip() for x in read_lines(p) if x.strip().startswith(("ExecStart=", "OnCalendar="))]
        rep.add(f"System unit no package owns: {p}: {' ; '.join(starts)[:200]}")
    for p in sorted(glob.glob(str(HOME / ".config/systemd/user/*"))):
        if os.path.isfile(p) and not os.path.islink(p):
            starts = [x.strip() for x in read_lines(p) if x.strip().startswith("ExecStart=")]
            rep.add(f"User unit: {short(p)}: {' ; '.join(starts)[:200]}")
    for p in sorted(glob.glob(str(HOME / ".config/autostart/*.desktop"))):
        starts = [x.strip() for x in read_lines(p) if x.startswith(("Exec=", "Hidden="))]
        rep.add(f"Autostart: {short(p)}: {' ; '.join(starts)[:200]}")
    rep.add("System-wide autostart no package owns: " + (", ".join(owners.unowned(glob.glob("/etc/xdg/autostart/*")))
                                                         or "none"))
    rep.add("/etc/profile.d no package owns: " + (", ".join(owners.unowned(glob.glob("/etc/profile.d/*"))) or "none"))
    for f in [HOME / n for n in (".bashrc", ".profile", ".bash_profile", ".bash_login", ".zshrc", ".bash_logout")] + \
             [Path("/etc/bash.bashrc"), Path("/etc/profile"), Path("/etc/environment")]:
        if f.exists():
            hits = [f"{i}: {x.strip()[:150]}" for i, x in enumerate(read_lines(f), 1)
                    if SUSPICIOUS_SHELL.search(x)]
            if hits:
                rep.add(f"Shell file {short(str(f))}: " + " | ".join(hits[:8]))
    rep.add("PAM files no package owns: " + (", ".join(owners.unowned(glob.glob("/etc/pam.d/*"))) or "none"))


def privileges(rep: Report, owners: Owners) -> None:
    rep.section("SUID/SGID and capabilities")
    o, e, c = run(["find", "/", "-xdev", "(", "-perm", "-4000", "-o", "-perm", "-2000", ")", "-type", "f"], timeout=300)
    if c == -1:  # find missing or timed out: never report "none" then
        rep.add(f"SUID/SGID files: NOT CHECKED ({e[:120]})")
    else:
        suid = o.splitlines()
        rep.add(f"SUID/SGID files: {len(suid)}; no package owns: " + (", ".join(owners.unowned(suid)) or "none"))
    getcap = shutil.which("getcap") or ("/usr/sbin/getcap" if os.path.exists("/usr/sbin/getcap") else None)
    if getcap:
        o, _, _ = run([getcap, "-r", "/usr", "/opt"], timeout=300)
        caps = [x for x in o.splitlines() if x.strip()]
        rep.add("Files with capabilities: " + " | ".join(
            f"{x}{'' if owners.of(x.split()[0]) else '  (NO PACKAGE)'}" for x in caps))
    rep.section("Programs in system folders that no package owns")
    programs = [p for d in ("/usr/bin", "/usr/sbin") for p in glob.glob(d + "/*") if os.path.isfile(p)]
    alone = owners.unowned(programs)
    rep.add(f"/usr/bin and /usr/sbin: {len(programs)} files, no package owns: {len(alone)}")
    rep.lines += [f"    {p}" for p in alone[:60]]
    rep.section("Executables in /tmp, /var/tmp and /dev/shm")
    o, e, c = run(["find", "/tmp", "/var/tmp", "/dev/shm", "-maxdepth", "5", "-type", "f", "-perm", "/111"])
    rep.add(f"NOT CHECKED ({e[:120]})" if c == -1 else ("\n".join(o.splitlines()[:60]) or "none"))


def runtime(rep: Report) -> None:
    rep.section("Processes")
    unreadable, odd = 0, []
    for pid in filter(str.isdigit, os.listdir("/proc")):
        try:
            exe = os.readlink(f"/proc/{pid}/exe")
        except OSError:
            unreadable += 1
            continue
        if exe.endswith(" (deleted)") or exe.startswith(("/tmp/", "/dev/shm/", "/var/tmp/")) or "/." in exe:
            try:
                cmd = Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\0", b" ").decode(errors="replace")[:160]
            except OSError:
                cmd = "?"
            odd.append(f"{pid} {short(exe)} | {cmd}")
    rep.add(f"Processes whose program is not readable (other users, kernel threads): {unreadable}")
    rep.add("Odd (deleted program, temporary or hidden folder): " + (" || ".join(odd[:30]) or "none"))
    rep.section("Open ports")
    o, _, _ = run(["ss", "-tulpnH"])
    for line in o.splitlines():
        t = line.split()
        if len(t) >= 5:
            rep.add(f"{'ALL INTERFACES ' if open_to_all(t[4]) else ''}{t[0]} {t[4]} {' '.join(t[6:])[:90]}")
    rep.section("SSH")
    keys = HOME / ".ssh" / "authorized_keys"
    rep.add("authorized_keys: " + ((run(["ssh-keygen", "-lf", str(keys)])[0].replace("\n", " | ") or "empty")
                                   if keys.exists() else "none"))
    rep.section("Kernel modules outside the kernel package")
    modinfo = shutil.which("modinfo") or "/usr/sbin/modinfo"
    for line in read_lines("/proc/modules"):
        module = line.split()[0]
        path = run([modinfo, "-n", module])[0]
        if path and "/kernel/" not in path:
            rep.add(f"    {module}: {path}")
    rep.section("Browser extensions")
    folders = [HOME / ".config"] + ([Path(os.environ["PC_CHECK_BROWSER_PROFILE_DIR"]).expanduser()]
                                    if os.environ.get("PC_CHECK_BROWSER_PROFILE_DIR") else [])
    manifests = sorted({str(m) for m in find_files(folders, "manifest.json", 7, ("node_modules", ".git", "Cache"))
                        if m.parent.parent.parent.name == "Extensions"})
    for manifest in manifests:
        parts = Path(manifest).parts
        i = parts.index("Extensions")
        version = ""
        try:
            version = json.loads(Path(manifest).read_text(encoding="utf-8-sig")).get("version", "")
        except (OSError, ValueError):
            pass
        rep.add(f"{short('/'.join(parts[:i]))}: {extension_name(Path(manifest))} {version} [{parts[i + 1]}]")


def write_private(path: Path, text: str) -> None:
    """A new file only this user can read; an existing file or a link in its place is refused."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="linux-pc-check", description=__doc__.splitlines()[0] if __doc__ else "")
    parser.add_argument("report", type=Path, help="text report to write")
    parser.add_argument("details", type=Path, help="JSON with the machine-readable findings")
    parser.add_argument("--offline", action="store_true", help="skip the OSV lookup (nothing leaves the machine)")
    parser.add_argument("--pip-check", action="store_true",
                        help="also run pip check in every environment (this starts each environment's Python)")
    parser.add_argument("--version", action="version", version=__version__)
    args = parser.parse_args(argv)
    if args.report.resolve() == args.details.resolve():
        parser.error("report and details need two different files")
    if args.report.exists() or args.details.exists():
        parser.error("an output file exists already; choose new names")
    if not Path("/var/lib/dpkg").is_dir():
        parser.error("this check is for Debian and Ubuntu (dpkg was not found)")
    rep, owners = Report(), Owners()
    found: dict = {"PyPI": {}, "npm": {}}

    def guarded(title: str, step) -> None:  # one failing part must not cost the whole report
        try:
            step()
        except Exception as exc:  # noqa: BLE001 - reported in the report itself
            rep.section(title)
            rep.add(f"COULD NOT BE CHECKED: {type(exc).__name__}: {exc}")

    guarded("System", lambda: system(rep))
    guarded("dpkg and APT", lambda: packages(rep, owners))
    guarded("Software outside APT", lambda: outside_apt(rep, owners))
    guarded("Python environments", lambda: found.update(PyPI=python_envs(rep, args.pip_check)))
    guarded("Node and npm", lambda: found.update(npm=npm_locks(rep)))
    if args.offline:
        rep.section("OSV database")
        rep.add("skipped (--offline)")
    else:
        guarded("OSV database", lambda: osv_check(rep, found))
    guarded("Autostart", lambda: persistence(rep, owners))
    guarded("Special rights", lambda: privileges(rep, owners))
    guarded("Runtime", lambda: runtime(rep))
    write_private(args.report, "\n".join(rep.lines) + "\n")
    write_private(args.details, json.dumps(rep.details, ensure_ascii=False, indent=1))
    print(f"done: {len(rep.lines)} report lines in {args.report}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
