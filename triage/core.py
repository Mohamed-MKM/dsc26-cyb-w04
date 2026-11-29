"""triage: read Semgrep SARIF and Bandit JSON, dedupe, suppress, diff a baseline, gate a build.

Fill in every function. Keep the names and signatures exactly as they are: the grader imports them.
The full rules are in README.md ("What to build").
"""
from __future__ import annotations
from dataclasses import dataclass, field
from datetime import date
import hashlib, json, re
from urllib.parse import unquote

SEVERITIES = ["info", "low", "medium", "high", "critical"]

@dataclass(frozen=True)
class Finding:
    tool: str
    rule_id: str
    path: str
    line: int
    severity: str
    cwe: int | None
    message: str
    code: str

@dataclass
class Group:
    key: str
    path: str
    line: int
    severity: str
    findings: list[Finding] = field(default_factory=list)
    @property
    def tools(self):
        return sorted({f.tool for f in self.findings})
    @property
    def fingerprints(self):
        return sorted({fingerprint(f) for f in self.findings})

@dataclass(frozen=True)
class Suppression:
    fingerprint: str
    reason: str
    expires: date
    by: str

def normalize_path(raw: str, project: str) -> str:
    value = str(raw or "").replace("\\", "/")
    if value.startswith("file://"):
        value = unquote(value[7:]).lstrip("/")
    parts = [p for p in value.split("/") if p not in ("", ".")]
    if parts and re.fullmatch(r"[A-Za-z]:", parts[0]):
        parts = parts[1:]
    marker = str(project).replace("\\", "/").strip("/").split("/")[-1]
    if marker and marker in parts:
        parts = parts[len(parts) - 1 - parts[::-1].index(marker) + 1:]
    return "/".join(parts)

def fingerprint(f: Finding) -> str:
    code = " ".join(f.code.split())
    return hashlib.sha256(f"{f.tool}|{f.rule_id}|{f.path}|{code}".encode("utf-8")).hexdigest()

def _read(path):
    with open(path, encoding="utf-8") as stream:
        return json.load(stream)

def _level(value):
    return {"error":"high", "warning":"medium", "note":"low", "none":"info"}.get(str(value or "warning").lower(), "medium")

def _score(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 < value <= 10:
        return None
    if value >= 9: return "critical"
    if value >= 7: return "high"
    if value >= 4: return "medium"
    return "low"

def _cwe(tags):
    for tag in tags if isinstance(tags, list) else []:
        m = re.match(r"^CWE-(\d+)", str(tag))
        if m: return int(m.group(1))
    return None

def load_semgrep_sarif(path, project: str) -> list[Finding]:
    data = _read(path)
    out = []
    for run in data.get("runs", []):
        driver = run.get("tool", {}).get("driver", {})
        rules = {str(r.get("id")): r for r in driver.get("rules", []) or [] if r.get("id") is not None}
        for result in run.get("results", []) or []:
            rid = str(result.get("ruleId", ""))
            rule = rules.get(rid, {})
            props = rule.get("properties", {}) or {}
            severity = _score(props.get("security-severity"))
            if severity is None:
                level = result.get("level")
                if level is None:
                    level = (rule.get("defaultConfiguration", {}) or {}).get("level")
                severity = _level(level)
            locations = result.get("locations", []) or []
            physical = (locations[0].get("physicalLocation", {}) or {}) if locations else {}
            artifact = physical.get("artifactLocation", {}) or {}
            region = physical.get("region", {}) or {}
            snippet = str((region.get("snippet", {}) or {}).get("text", "") or "")
            code = snippet.splitlines()[0] if snippet.splitlines() else ""
            message = (result.get("message", {}) or {}).get("text", "") or ""
            out.append(Finding("semgrep", rid, normalize_path(artifact.get("uri", ""), project),
                               int(region.get("startLine", 0) or 0), severity,
                               _cwe(props.get("tags", [])), str(message), code))
    return out

def _bandit_line(code, wanted):
    for row in str(code or "").splitlines():
        m = re.match(r"^\s*(\d+)\s+(.*)$", row)
        if m and int(m.group(1)) == wanted:
            return m.group(2)
    return ""

def load_bandit(path, project: str) -> list[Finding]:
    data = _read(path)
    out = []
    for item in data.get("results", []) or []:
        severity = {"HIGH":"high", "MEDIUM":"medium", "LOW":"low"}.get(str(item.get("issue_severity", "")).upper(), "info")
        if str(item.get("issue_confidence", "")).upper() == "LOW":
            severity = SEVERITIES[max(0, SEVERITIES.index(severity)-1)]
        cwe_raw = (item.get("issue_cwe") or {}).get("id")
        try: cwe = int(cwe_raw) if cwe_raw is not None else None
        except (ValueError, TypeError): cwe = None
        line = int(item.get("line_number", 0) or 0)
        out.append(Finding("bandit", str(item.get("test_id", "")),
                           normalize_path(item.get("filename", ""), project), line, severity,
                           cwe, str(item.get("issue_text", "") or ""),
                           _bandit_line(item.get("code", ""), line)))
    return out

def issue_key(f: Finding, equivalences: dict[str, str]) -> str:
    if f"{f.tool}:{f.rule_id}" in equivalences:
        return str(equivalences[f"{f.tool}:{f.rule_id}"])
    return f"CWE-{f.cwe}" if f.cwe is not None else f"{f.tool}:{f.rule_id}"

def dedupe(findings: list[Finding], equivalences: dict[str, str] | None = None) -> list[Group]:
    buckets = {}
    for f in findings:
        k = (f.path, f.line, issue_key(f, equivalences or {}))
        buckets.setdefault(k, []).append(f)
    groups = []
    for (path, line, key), members in buckets.items():
        members.sort(key=lambda f: (f.tool, f.rule_id, f.severity, f.message, f.code, fingerprint(f)))
        sev = max((f.severity for f in members), key=SEVERITIES.index)
        groups.append(Group(key, path, line, sev, members))
    groups.sort(key=lambda g: (-SEVERITIES.index(g.severity), g.path, g.line, g.key))
    return groups

def load_suppressions(entries: list[dict]) -> tuple[list[Suppression], list[dict]]:
    valid, invalid = [], []
    for entry in entries:
        try:
            if not isinstance(entry, dict): raise ValueError()
            fp, reason, by, expiry = (entry.get("fingerprint"), entry.get("reason"),
                                      entry.get("by"), entry.get("expires"))
            if not isinstance(fp, str) or not re.fullmatch(r"[0-9a-f]{64}", fp): raise ValueError()
            if not isinstance(reason, str) or len(reason.strip()) < 10: raise ValueError()
            if not isinstance(by, str) or not by.strip(): raise ValueError()
            if not isinstance(expiry, str): raise ValueError()
            valid.append(Suppression(fp, reason.strip(), date.fromisoformat(expiry), by.strip()))
        except (ValueError, TypeError, OverflowError):
            invalid.append(entry)
    return valid, invalid

def apply_suppressions(groups: list[Group], suppressions: list[Suppression], today: date):
    active, suppressed = [], []
    allowed = {s.fingerprint for s in suppressions if s.expires >= today}
    for g in groups:
        (suppressed if any(fp in allowed for fp in g.fingerprints) else active).append(g)
    return active, suppressed

def diff_baseline(groups: list[Group], baseline: set[str]):
    new, existing, seen = [], [], set()
    for g in groups:
        fps = set(g.fingerprints); seen.update(fps)
        (existing if fps & baseline else new).append(g)
    return new, existing, sorted(set(baseline) - seen)

def gate(new_active: list[Group], fail_on: str) -> bool:
    threshold = SEVERITIES.index(fail_on)
    return not any(SEVERITIES.index(g.severity) >= threshold for g in new_active)
