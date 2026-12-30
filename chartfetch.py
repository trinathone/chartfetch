#!/usr/bin/env python3
"""chartfetch - audit a Helm chart for things that get fetched or trusted at load time.

Point it at a chart directory or a packaged .tgz and it reports what the chart
can pull in from outside itself, and what it does not pin down:

  * external $ref entries in values.schema.json, including those in subcharts
    (file:// refs, http(s) URLs, cloud metadata hosts, odd schemes, relative
    paths that climb out of the chart)
  * dependency registries and how widely a credential for one would apply
  * missing provenance: no Chart.lock, no digest, version ranges instead of
    exact pins
  * unsafe home and icon URL schemes in Chart.yaml
  * archive shape compared with the limits Helm enforces when it loads a
    chart (decompressed size, directory depth, entry count)

It uses only the Python standard library (3.10+) and never touches the
network. It reads the chart, prints findings, and exits non-zero when
something serious is found.
"""

import argparse
import json
import os
import re
import sys
import tarfile
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

VERSION = "0.1.0"

# Limits Helm applies while loading a chart archive.
HELM_MAX_DECOMPRESSED = 300 * 1024 * 1024
HELM_MAX_DEPTH = 30
HELM_MAX_ENTRIES = 50000

# Hosts that expose cloud instance metadata and credentials.
METADATA_HOSTS = {"169.254.169.254", "metadata.google.internal", "100.100.100.200"}

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

CHART_SCALAR_KEYS = (
    "name",
    "version",
    "home",
    "icon",
    "apiVersion",
    "digest",
    "generated",
    "type",
    "appVersion",
    "description",
)


@dataclass
class Finding:
    severity: str  # CRITICAL, HIGH, MEDIUM or LOW
    code: str
    where: str
    message: str

    def line(self) -> str:
        return f"{self.severity:<8} {self.code:<16} {self.where}: {self.message}"


# ---------------------------------------------------------------------------
# Minimal YAML subset for Chart.yaml and Chart.lock
# ---------------------------------------------------------------------------

_KEY_VALUE = re.compile(r"^([A-Za-z_][\w.\-]*):(?:\s+(.*))?\s*$")


def _clean_scalar(raw: str) -> str:
    """Strip quotes and trailing comments from a scalar value."""
    s = raw.strip()
    if not s:
        return ""
    if s[0] in "\"'":
        quote = s[0]
        end = s.find(quote, 1)
        if end != -1:
            return s[1:end]
        return s[1:]
    m = re.search(r"\s#", s)
    if m:
        s = s[: m.start()]
    return s.strip()


def _split_pair(text: str):
    """Return (key, value) for a 'key: value' string, or None."""
    m = _KEY_VALUE.match(text.strip())
    if not m:
        return None
    return m.group(1), _clean_scalar(m.group(2) or "")


def parse_chart_yaml(text: str) -> dict:
    """Parse the parts of Chart.yaml or Chart.lock that chartfetch needs.

    Returns top-level scalars plus "dependencies": a list of dicts. Anything
    else (maintainers, annotations, keyword lists) is skipped.
    """
    result: dict = {"dependencies": []}
    in_deps = False
    item_indent = None
    current = None

    for raw in text.splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith("#") or stripped == "---":
            continue
        indent = len(raw) - len(raw.lstrip(" "))

        if indent == 0 and not stripped.startswith("- "):
            in_deps = False
            current = None
            item_indent = None
            pair = _split_pair(raw)
            if pair is None:
                continue
            key, value = pair
            if key == "dependencies":
                in_deps = True
            elif key in CHART_SCALAR_KEYS:
                result[key] = value
            continue

        if not in_deps:
            continue

        if stripped.startswith("- "):
            if item_indent is None:
                item_indent = indent
            if indent != item_indent:
                continue  # nested list inside a dependency (tags etc.)
            current = {}
            result["dependencies"].append(current)
            pair = _split_pair(stripped[2:])
            if pair:
                current[pair[0]] = pair[1]
            continue

        if current is None or item_indent is None:
            continue
        # Only direct keys of the item; deeper nesting is ignored.
        if indent == item_indent + 2:
            pair = _split_pair(stripped)
            if pair:
                current[pair[0]] = pair[1]

    return result


def is_range_version(v: str) -> bool:
    """True if a dependency version is a range rather than an exact pin."""
    if v is None:
        return False
    v = v.strip()
    if not v:
        return False
    if v == "*":
        return True
    if any(c in v for c in ">=<~^|*"):
        return True
    if " - " in v or " " in v:
        return True
    if v.lower().endswith(".x"):
        return True
    return False


def registry_host(repo: str) -> str:
    """Name the registry a dependency repository points at."""
    repo = (repo or "").strip()
    if not repo:
        return ""
    if repo.startswith("@"):
        return "@" + repo[1:].split("/", 1)[0]
    lowered = repo.lower()
    if lowered.startswith(("oci://", "https://", "http://")):
        return urlparse(repo).netloc.lower()
    return "file:"


# ---------------------------------------------------------------------------
# values.schema.json scanning
# ---------------------------------------------------------------------------

_HELM_NOTE = (
    "Helm versions before 4.3.3/3.22.2 fetched this during install/template/lint, "
    "outside chart digest/provenance; verify pinned Helm and prefer internal refs"
)


def _pointer_escape(part: str) -> str:
    return part.replace("~", "~0").replace("/", "~1")


def _collect_refs(node, path: str, out: list) -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            child = f"{path}/{_pointer_escape(str(key))}"
            if key == "$ref" and isinstance(value, str):
                out.append((child, value))
            else:
                _collect_refs(value, child, out)
    elif isinstance(node, list):
        for i, value in enumerate(node):
            _collect_refs(value, f"{path}/{i}", out)


def _escapes_chart(path: str) -> bool:
    """True if a relative path climbs above its starting directory."""
    if path.startswith("/") or path.startswith("\\"):
        return True
    depth = 0
    for part in re.split(r"[/\\]", path):
        if part in ("", "."):
            continue
        if part == "..":
            depth -= 1
            if depth < 0:
                return True
        else:
            depth += 1
    return False


def scan_schema_refs(schema_text: str, where: str, findings: list) -> None:
    """Report every external $ref found in a values.schema.json document."""
    try:
        doc = json.loads(schema_text)
    except (ValueError, RecursionError) as exc:
        findings.append(
            Finding("MEDIUM", "BAD-SCHEMA", where, f"not valid JSON: {exc}")
        )
        return

    refs: list = []
    _collect_refs(doc, "", refs)

    for pointer, ref in refs:
        loc = f"{where}#{pointer}"
        if ref.startswith("#"):
            continue
        parsed = urlparse(ref)
        scheme = parsed.scheme.lower()

        if scheme == "file":
            findings.append(
                Finding(
                    "CRITICAL",
                    "EXT-REF-FILE",
                    loc,
                    f"$ref {ref!r} reads a local file at schema load; {_HELM_NOTE}",
                )
            )
        elif scheme in ("http", "https"):
            host = (parsed.hostname or "").lower()
            if host in METADATA_HOSTS:
                findings.append(
                    Finding(
                        "CRITICAL",
                        "EXT-REF-METADATA",
                        loc,
                        f"$ref {ref!r} targets cloud metadata host {host}; {_HELM_NOTE}",
                    )
                )
            elif scheme == "http":
                findings.append(
                    Finding(
                        "CRITICAL",
                        "EXT-REF-HTTP",
                        loc,
                        f"$ref {ref!r} is fetched over plain http; {_HELM_NOTE}",
                    )
                )
            else:
                findings.append(
                    Finding(
                        "HIGH",
                        "EXT-REF-HTTPS",
                        loc,
                        f"$ref {ref!r} is fetched over https; {_HELM_NOTE}",
                    )
                )
        elif scheme:
            findings.append(
                Finding(
                    "HIGH",
                    "EXT-REF-SCHEME",
                    loc,
                    f"$ref {ref!r} uses unexpected scheme {scheme!r}; {_HELM_NOTE}",
                )
            )
        else:
            target = ref.split("#", 1)[0]
            if _escapes_chart(target):
                findings.append(
                    Finding(
                        "HIGH",
                        "EXT-REF-ESCAPE",
                        loc,
                        f"$ref {ref!r} points outside the chart directory",
                    )
                )
            else:
                findings.append(
                    Finding(
                        "MEDIUM",
                        "EXT-REF-RELATIVE",
                        loc,
                        f"$ref {ref!r} loads another file at schema load; "
                        "it is not covered by the values digest",
                    )
                )


# ---------------------------------------------------------------------------
# Chart discovery
# ---------------------------------------------------------------------------


def find_chart_dirs(root: Path) -> list:
    """Return root plus every nested subchart directory under charts/.

    Only subchart directories that contain a Chart.yaml are included. The root
    is always first; the rest are sorted by path.
    """
    root = Path(root)
    found: list = []

    def walk(directory: Path) -> None:
        charts = directory / "charts"
        if not charts.is_dir():
            return
        for child in sorted(charts.iterdir()):
            if child.is_dir() and (child / "Chart.yaml").is_file():
                found.append(child)
                walk(child)

    walk(root)
    found.sort(key=lambda p: str(p))
    return [root] + found


# ---------------------------------------------------------------------------
# Chart.yaml audits
# ---------------------------------------------------------------------------

_DANGEROUS_SCHEMES = ("javascript", "data", "file", "vbscript")
_MAX_READ = 8 * 1024 * 1024


def audit_chart_meta(meta: dict, where: str, findings: list) -> None:
    """Check the home and icon URLs in a parsed Chart.yaml."""
    for field in ("home", "icon"):
        value = meta.get(field)
        if not value:
            continue
        scheme = urlparse(value).scheme.lower()
        if scheme == "https":
            continue
        if scheme == "http":
            sev, note = "MEDIUM", "plain http"
        elif scheme in _DANGEROUS_SCHEMES:
            sev, note = "CRITICAL", f"dangerous scheme {scheme!r}"
        elif scheme:
            sev, note = "HIGH", f"unexpected scheme {scheme!r}"
        else:
            sev, note = "LOW", "relative, unusual"
        findings.append(
            Finding(
                sev,
                "UNSAFE-URL",
                where,
                f"{field} {value!r} uses {note} (scheme: {scheme or 'none'})",
            )
        )


def _lock_where(where: str) -> str:
    if where.endswith("Chart.yaml"):
        return where[: -len("Chart.yaml")] + "Chart.lock"
    return where


def audit_dependencies(
    meta: dict, lock_meta, where: str, findings: list, is_root: bool
) -> None:
    """Check dependency sources, version pins and lock consistency."""
    deps = meta.get("dependencies", [])
    hosts: set = set()

    for dep in deps:
        name = dep.get("name") or "?"
        repo = (dep.get("repository") or "").strip()
        label = f"dependency {name!r}"
        if not repo:
            findings.append(
                Finding(
                    "MEDIUM",
                    "DEP-NO-REPO",
                    where,
                    f"{label} has no repository: cannot tell where it is "
                    "fetched from; a local charts/ copy may be stale",
                )
            )
        elif repo.startswith("@"):
            findings.append(
                Finding(
                    "MEDIUM",
                    "DEP-ALIAS",
                    where,
                    f"{label} uses repository alias {repo!r}: the alias resolves "
                    "from local helm repo config and is not pinned in the chart",
                )
            )
        elif repo.lower().startswith("http://"):
            findings.append(
                Finding(
                    "HIGH",
                    "DEP-HTTP-REPO",
                    where,
                    f"{label} is fetched from {repo!r} over plain http",
                )
            )
        elif registry_host(repo) == "file:":
            findings.append(
                Finding(
                    "LOW",
                    "DEP-FILE-REPO",
                    where,
                    f"{label} comes from local path {repo!r}",
                )
            )

        host = registry_host(repo)
        if host and host != "file:" and not host.startswith("@"):
            hosts.add(host)

        version = dep.get("version", "")
        if is_range_version(version):
            findings.append(
                Finding(
                    "MEDIUM",
                    "DEP-RANGE",
                    where,
                    f"{label} version {version!r} is a range: it resolves at "
                    "fetch time and the lock pins it only if the lock is current",
                )
            )

    if len(hosts) > 1:
        findings.append(
            Finding(
                "HIGH",
                "MULTI-REGISTRY",
                where,
                f"chart pulls from {len(hosts)} distinct registries "
                f"({', '.join(sorted(hosts))}); credentials passed to helm on the "
                "command line or in repo config are not scoped per-dependency in "
                "the chart, confirm every host is intended to receive them",
            )
        )

    if not is_root or not deps:
        return

    lock_where = _lock_where(where)
    if lock_meta is None:
        findings.append(
            Finding(
                "MEDIUM",
                "NO-LOCK",
                where,
                "no Chart.lock: no pinned versions or digest to verify what was fetched",
            )
        )
        return

    digest = lock_meta.get("digest", "")
    if not digest or not digest.startswith("sha256:"):
        findings.append(
            Finding(
                "MEDIUM",
                "LOCK-DIGEST",
                lock_where,
                "digest is missing or is not a sha256 value",
            )
        )

    lock_deps = {d.get("name"): d for d in lock_meta.get("dependencies", [])}
    chart_names = set()
    for dep in deps:
        name = dep.get("name")
        chart_names.add(name)
        locked = lock_deps.get(name)
        if locked is None:
            findings.append(
                Finding(
                    "HIGH",
                    "LOCK-MISSING-DEP",
                    lock_where,
                    f"dependency {name!r} is in Chart.yaml but not in Chart.lock",
                )
            )
            continue
        version = dep.get("version", "")
        if not is_range_version(version) and version != locked.get("version", ""):
            findings.append(
                Finding(
                    "HIGH",
                    "LOCK-VERSION-DRIFT",
                    lock_where,
                    f"dependency {name!r} is {version!r} in Chart.yaml but "
                    f"{locked.get('version', '')!r} in Chart.lock",
                )
            )
        repo = (dep.get("repository") or "").strip()
        locked_repo = (locked.get("repository") or "").strip()
        if repo != locked_repo:
            findings.append(
                Finding(
                    "HIGH",
                    "LOCK-REPO-DRIFT",
                    lock_where,
                    f"dependency {name!r} repository is {repo!r} in Chart.yaml "
                    f"but {locked_repo!r} in Chart.lock",
                )
            )

    for name in lock_deps:
        if name not in chart_names:
            findings.append(
                Finding(
                    "LOW",
                    "LOCK-EXTRA-DEP",
                    lock_where,
                    f"dependency {name!r} is in Chart.lock but not in Chart.yaml",
                )
            )


# ---------------------------------------------------------------------------
# Targets: directories and archives
# ---------------------------------------------------------------------------


def _read_text(path: Path) -> str:
    with open(path, "rb") as fh:
        return fh.read(_MAX_READ).decode("utf-8", errors="replace")


def audit_dir(root: Path) -> list:
    """Audit a chart directory and every subchart under charts/."""
    root = Path(root)
    findings: list = []
    for directory in find_chart_dirs(root):
        is_root = directory == root
        prefix = "" if is_root else directory.relative_to(root).as_posix() + "/"
        chart_file = directory / "Chart.yaml"
        if not chart_file.is_file():
            continue
        where = prefix + "Chart.yaml"
        meta = parse_chart_yaml(_read_text(chart_file))
        lock_file = directory / "Chart.lock"
        lock = parse_chart_yaml(_read_text(lock_file)) if lock_file.is_file() else None
        audit_chart_meta(meta, where, findings)
        audit_dependencies(meta, lock, where, findings, is_root)

        schema_file = directory / "values.schema.json"
        if schema_file.is_file():
            scan_schema_refs(
                _read_text(schema_file), prefix + "values.schema.json", findings
            )
    return findings


def _parts(name: str) -> list:
    return [p for p in re.split(r"[/\\]", name) if p not in ("", ".")]


def audit_tgz(path: Path) -> list:
    """Audit a packaged chart without extracting anything to disk."""
    findings: list = []
    try:
        tf = tarfile.open(path, "r:gz")
    except (tarfile.TarError, OSError):
        tf = tarfile.open(path, "r:*")

    with tf:
        members = tf.getmembers()
        label = Path(path).name

        if len(members) > HELM_MAX_ENTRIES:
            findings.append(
                Finding(
                    "CRITICAL",
                    "ARCHIVE-ENTRIES",
                    label,
                    f"{len(members)} entries exceeds the Helm limit of {HELM_MAX_ENTRIES}",
                )
            )

        total = sum(m.size for m in members if m.isfile())
        if total > HELM_MAX_DECOMPRESSED:
            findings.append(
                Finding(
                    "CRITICAL",
                    "ARCHIVE-SIZE",
                    label,
                    f"decompressed size {total} bytes exceeds the Helm limit of "
                    f"{HELM_MAX_DECOMPRESSED} bytes",
                )
            )

        max_depth = max((len(_parts(m.name)) for m in members), default=0)
        if max_depth > HELM_MAX_DEPTH:
            findings.append(
                Finding(
                    "HIGH",
                    "ARCHIVE-DEPTH",
                    label,
                    f"directory depth {max_depth} exceeds the Helm limit of {HELM_MAX_DEPTH}",
                )
            )

        traversal = 0
        for m in members:
            parts = re.split(r"[/\\]", m.name)
            if m.name.startswith(("/", "\\")) or ".." in parts:
                traversal += 1
                if traversal <= 10:
                    findings.append(
                        Finding(
                            "CRITICAL",
                            "ARCHIVE-TRAVERSAL",
                            m.name,
                            "member path is absolute or climbs out of the extraction directory",
                        )
                    )
            if m.issym() or m.islnk():
                target = m.linkname
                if target.startswith(("/", "\\")) or ".." in re.split(r"[/\\]", target):
                    findings.append(
                        Finding(
                            "HIGH",
                            "ARCHIVE-LINK",
                            m.name,
                            f"link points to {target!r}, outside the chart",
                        )
                    )

        files = {"/".join(_parts(m.name)): m for m in members if m.isfile()}

        def read_member(key: str):
            member = files.get(key)
            if member is None:
                return None
            fh = tf.extractfile(member)
            if fh is None:
                return None
            with fh:
                return fh.read(_MAX_READ).decode("utf-8", errors="replace")

        chart_keys = [k for k in files if k.split("/")[-1] == "Chart.yaml"]
        if not chart_keys:
            return findings
        top = min(chart_keys, key=lambda k: (k.count("/"), k))
        selected = [top]
        for key in sorted(chart_keys):
            pieces = key.split("/")
            if key != top and len(pieces) >= 3 and pieces[-3] == "charts":
                selected.append(key)

        for key in selected:
            directory = key.rsplit("/", 1)[0] if "/" in key else ""
            prefix = directory + "/" if directory else ""
            meta = parse_chart_yaml(read_member(key) or "")
            lock_text = read_member(prefix + "Chart.lock")
            lock = parse_chart_yaml(lock_text) if lock_text is not None else None
            audit_chart_meta(meta, key, findings)
            audit_dependencies(meta, lock, key, findings, key == top)
            schema_text = read_member(prefix + "values.schema.json")
            if schema_text is not None:
                scan_schema_refs(schema_text, prefix + "values.schema.json", findings)

    return findings


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------


def _verdict(counts: Counter) -> str:
    if counts["CRITICAL"] or counts["HIGH"]:
        return "BLOCK"
    if counts["MEDIUM"] or counts["LOW"]:
        return "WARN"
    return "CLEAN"


def render(findings: list, target_label: str, as_json: bool, quiet: bool) -> str:
    ordered = sorted(
        findings,
        key=lambda f: (SEVERITY_ORDER.get(f.severity, 99), f.code, f.where),
    )
    counts = Counter(f.severity for f in ordered)
    verdict = _verdict(counts)

    if as_json:
        return json.dumps(
            {
                "target": target_label,
                "findings": [
                    {
                        "severity": f.severity,
                        "code": f.code,
                        "where": f.where,
                        "message": f.message,
                    }
                    for f in ordered
                ],
                "summary": {sev: counts[sev] for sev in SEVERITY_ORDER},
                "verdict": verdict,
            },
            indent=2,
        )

    if quiet:
        return f"verdict: {verdict}"

    lines = [f"chartfetch: {target_label}"]
    if ordered:
        lines.extend("  " + f.line() for f in ordered)
    else:
        lines.append("  no findings")
    lines.append(
        f"{len(ordered)} finding(s): {counts['CRITICAL']} CRITICAL, "
        f"{counts['HIGH']} HIGH, {counts['MEDIUM']} MEDIUM, {counts['LOW']} LOW"
    )
    lines.append(f"verdict: {verdict}")
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="chartfetch",
        description="Audit a Helm chart for things fetched or trusted at load time.",
    )
    parser.add_argument(
        "target", help="chart directory, .tgz/.tar.gz/.tar archive, or Chart.yaml"
    )
    parser.add_argument("--json", action="store_true", help="print JSON output")
    parser.add_argument(
        "--strict", action="store_true", help="exit 1 on warnings as well as blocks"
    )
    parser.add_argument(
        "--quiet", action="store_true", help="print only the verdict line"
    )
    parser.add_argument("--version", action="version", version=f"chartfetch {VERSION}")
    args = parser.parse_args(argv)

    target = Path(args.target)
    if not target.exists():
        print(f"chartfetch: error: {args.target}: no such file or directory", file=sys.stderr)
        return 2

    try:
        if target.is_file() and target.name == "Chart.yaml":
            target = target.parent
        if target.is_dir():
            if not (target / "Chart.yaml").is_file():
                print(
                    f"chartfetch: error: {args.target}: no Chart.yaml found",
                    file=sys.stderr,
                )
                return 2
            findings = audit_dir(target)
        elif target.name.lower().endswith((".tgz", ".tar.gz", ".tar")):
            findings = audit_tgz(target)
        else:
            print(
                f"chartfetch: error: {args.target}: not a chart directory, "
                "Chart.yaml or .tgz/.tar.gz/.tar archive",
                file=sys.stderr,
            )
            return 2
    except Exception as exc:  # unreadable or corrupt input
        print(f"chartfetch: error: {args.target}: cannot read: {exc}", file=sys.stderr)
        return 2

    print(render(findings, args.target, args.json, args.quiet))

    counts = Counter(f.severity for f in findings)
    verdict = _verdict(counts)
    if verdict == "BLOCK" or (args.strict and verdict == "WARN"):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
