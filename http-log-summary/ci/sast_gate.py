import json
import sys
from pathlib import Path


def main() -> int:
    if len(sys.argv) != 2:
        print("Usage: python3 ci/sast_gate.py <gosec.json>", file=sys.stderr)
        return 2

    try:
        report = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
        if report["Golang errors"]:
            raise ValueError(f"gosec could not analyze the project: {report['Golang errors']}")
        if report["Stats"]["files"] < 1:
            raise ValueError("gosec did not check any files")
        issues = report["Issues"]
        if not isinstance(issues, list):
            raise ValueError("expected a list of gosec findings")

        blocked = []
        for issue in issues:
            severity = issue["severity"].upper()
            cwe = issue.get("cwe") or {}
            cwe_id = str(cwe.get("id") or "")
            has_cwe = cwe_id.isdigit() and int(cwe_id) > 0
            if severity == "HIGH" or has_cwe:
                classification = f"CWE-{cwe_id}" if has_cwe else "CWE unavailable"
                blocked.append(
                    f"{issue['rule_id']} {classification} [{severity}] "
                    f"{issue['file']}:{issue['line']}"
                )
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as error:
        print(f"SAST scan or report error: {error}", file=sys.stderr)
        return 2

    if blocked:
        print("Security Gate: BLOCKED")
        print("\n".join(blocked))
        return 1

    print(f"Security Gate: PASSED ({len(issues)} findings, 0 blocking)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
