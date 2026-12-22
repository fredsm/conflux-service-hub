"""Summarize dependency scans without masking scanner failures.

Initial discovery is report-only for actual advisories; an incomplete scan
fails CI. Raw scanner reports remain downloadable from Actions.
"""
import json
import os
from pathlib import Path
import sys


def go_findings(raw):
    decoder = json.JSONDecoder()
    findings = set()
    reachable = set()
    configured = False
    pos = 0
    while pos < len(raw):
        while pos < len(raw) and raw[pos].isspace():
            pos += 1
        if pos == len(raw):
            break
        entry, pos = decoder.raw_decode(raw, pos)
        if not isinstance(entry, dict):
            raise ValueError("invalid Go scanner record")
        if isinstance(entry.get("config"), dict):
            configured = True
        if "finding" in entry:
            finding = entry["finding"]
            advisory = finding["osv"]
            if not isinstance(advisory, str) or not advisory:
                raise ValueError("invalid Go advisory")
            findings.add(advisory)
            if any(frame.get("function") for frame in finding.get("trace", [])):
                reachable.add(advisory)
    if not configured:
        raise ValueError("missing Go scanner configuration")
    return len(findings), len(reachable)


def npm_findings(raw):
    report = json.loads(raw)
    if "error" in report:
        raise ValueError("npm audit reported an error")
    counts = report["metadata"]["vulnerabilities"]
    keys = ("info", "low", "moderate", "high", "critical", "total")
    if any(type(counts[k]) is not int or counts[k] < 0 for k in keys):
        raise ValueError("invalid npm counts")
    if sum(counts[k] for k in keys[:-1]) != counts["total"]:
        raise ValueError("inconsistent npm counts")
    return counts


def main(args):
    if len(args) not in (3, 4) or (len(args) == 4 and args[3] != "--strict"):
        print("::error::Invalid security audit arguments")
        return 1
    strict = len(args) == 4
    directory, go_status, npm_status = Path(args[0]), int(args[1]), int(args[2])
    try:
        if go_status != 0 or npm_status not in (0, 1):
            raise ValueError("scanner invocation failed")
        total, reachable = go_findings((directory / "go.json").read_text(encoding="utf-8"))
        npm = npm_findings((directory / "npm.json").read_text(encoding="utf-8"))
        if npm_status == 1 and not npm["total"]:
            raise ValueError("npm audit failed without findings")
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        print("::error::Dependency security scan incomplete; inspect job logs and raw reports.")
        return 1
    summary = (
        "## Dependency security audit\n\n"
        f"- Go advisories reported: {total}; with function-level trace: {reachable}\n"
        f"- npm production advisories: {npm['total']} "
        f"(high: {npm['high']}, critical: {npm['critical']})\n"
        + ("- Findings block signed release packaging.\n" if strict else "- Findings are report-only for developer CI; inspect raw artifacts.\n")
    )
    print(summary)
    if summary_path := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary_path, "a", encoding="utf-8") as out:
            out.write(summary)
    if total or npm["total"]:
        if strict:
            print("::error::Dependency findings block release signing.")
            return 1
        print("::warning::Dependency advisories require documented triage before production release.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
