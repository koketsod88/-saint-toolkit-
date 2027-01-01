#!/usr/bin/env python3
import argparse
import json
import sys
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description="Gate CI on SAINT Sovereign SARIF differential output.")
    parser.add_argument("--sarif", required=True, type=Path, help="Path to saint.sarif.json")
    parser.add_argument("--diff", type=Path, help="Optional path to diff_summary.json")
    parser.add_argument("--max-new-critical", type=int, default=0)
    parser.add_argument("--max-new-high", type=int, default=0)
    parser.add_argument("--max-regressed", type=int, default=0)
    parser.add_argument("--require-differential", action="store_true")
    args = parser.parse_args()

    data = json.loads(args.sarif.read_text(encoding="utf-8"))
    runs = data.get("runs") or []
    if not runs:
        print("FAIL: SARIF contains no runs.", file=sys.stderr)
        return 2

    props = (runs[0].get("properties") or {}).get("saintDifferential")
    if args.require_differential and not isinstance(props, dict):
        print("FAIL: Missing saintDifferential run properties.", file=sys.stderr)
        return 2

    new_crit = 0
    new_high = 0
    regressed = 0

    for run in runs:
        tool_rules = {
            r.get("id"): r
            for r in ((run.get("tool") or {}).get("driver") or {}).get("rules") or []
        }
        for res in run.get("results") or []:
            r_props = res.get("properties") or {}
            state = str(r_props.get("diff_state") or r_props.get("state") or "").lower()
            level = str(res.get("level") or "").lower()
            rule_sev = str(
                (tool_rules.get(res.get("ruleId")) or {}).get("properties", {}).get("severity") or ""
            ).lower()

            if state in ("regressed", "regression"):
                regressed += 1
            if state in ("new", "regressed", "regression"):
                if level == "error" or rule_sev == "critical":
                    new_crit += 1
                elif rule_sev == "high":
                    new_high += 1

    if args.diff and args.diff.exists():
        diff_data = json.loads(args.diff.read_text(encoding="utf-8"))
        regressed = max(regressed, int(diff_data.get("regressed_count", 0) or 0))

    print(
        f"SARIF gate summary: new_critical={new_crit} (max {args.max_new_critical}), "
        f"new_high={new_high} (max {args.max_new_high}), "
        f"regressed={regressed} (max {args.max_regressed})"
    )

    if (
        new_crit > args.max_new_critical
        or new_high > args.max_new_high
        or regressed > args.max_regressed
    ):
        print("FAIL: SARIF regression gate threshold exceeded.", file=sys.stderr)
        return 1

    print("PASS: SARIF regression gate satisfied.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
