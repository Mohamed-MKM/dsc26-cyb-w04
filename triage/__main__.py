"""Command line:

python -m triage --sarif S --bandit B --project NAME [--equivalences E] [--baseline BASE]
                 [--suppressions SUP] [--today YYYY-MM-DD] [--fail-on high]

Print one JSON object with passed, new, existing, suppressed (lists of groups as objects with key, path,
line, severity, tools, fingerprints), fixed and invalid_suppressions (a count). Exit 0 if the gate
passes, 1 if it fails, 2 if an input file is missing, unreadable or not valid JSON. Suppressions apply
before the baseline comparison.
"""
from __future__ import annotations
import argparse, json, sys
from datetime import date
from .core import apply_suppressions, dedupe, diff_baseline, gate, load_bandit, load_semgrep_sarif, load_suppressions

def _json(path, default):
    if path is None: return default
    with open(path, encoding="utf-8") as f: return json.load(f)

def _group(g):
    return {"key":g.key, "path":g.path, "line":g.line, "severity":g.severity,
            "tools":g.tools, "fingerprints":g.fingerprints}

def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="triage")
    ap.add_argument("--sarif", required=True); ap.add_argument("--bandit", required=True)
    ap.add_argument("--project", required=True); ap.add_argument("--equivalences")
    ap.add_argument("--baseline"); ap.add_argument("--suppressions"); ap.add_argument("--today")
    ap.add_argument("--fail-on", default="high", choices=["info","low","medium","high","critical"])
    args = ap.parse_args(argv)
    try:
        today = date.fromisoformat(args.today) if args.today else date.today()
        findings = load_semgrep_sarif(args.sarif, args.project) + load_bandit(args.bandit, args.project)
        equivalences = _json(args.equivalences, {})
        baseline = _json(args.baseline, [])
        suppression_entries = _json(args.suppressions, [])
        if not isinstance(equivalences, dict) or not isinstance(baseline, list) or not isinstance(suppression_entries, list):
            raise ValueError("equivalences must be an object; baseline and suppressions must be lists")
        groups = dedupe(findings, equivalences)
        suppressions, invalid = load_suppressions(suppression_entries)
        active, suppressed = apply_suppressions(groups, suppressions, today)
        new, existing, fixed = diff_baseline(active, set(baseline))
        passed = gate(new, args.fail_on)
        print(json.dumps({"passed":passed, "new":[_group(g) for g in new],
                          "existing":[_group(g) for g in existing],
                          "suppressed":[_group(g) for g in suppressed],
                          "fixed":fixed, "invalid_suppressions":len(invalid)},
                         ensure_ascii=False, sort_keys=True))
        return 0 if passed else 1
    except (OSError, json.JSONDecodeError, UnicodeError, ValueError, TypeError) as exc:
        print(f"triage: {exc}", file=sys.stderr)
        return 2

if __name__ == "__main__":
    sys.exit(main())
