#!/usr/bin/env python3
"""Enforce the coverage targets from the improvement roadmap.

The input is the JSON emitted by `cargo llvm-cov --json`, which is the
`llvm-cov export` document:

    {"data": [{"files": [{"filename": "...", "summary": {"lines": {"percent": 91.2}}}]}]}

Targets:
  * `scope.rs` and `runner.rs`  >= 90% line coverage
  * every file under `aegis-parsers/src/` >= 80% line coverage

The script exits non-zero and names every file below its target, so CI prints
the modules that need a test instead of a single opaque percentage.
"""

import json
import sys

CORE_TARGET = 90.0
PARSER_TARGET = 80.0


def rules_for(path: str) -> list[tuple[str, float]]:
    normalized = path.replace("\\", "/")
    rules: list[tuple[str, float]] = []
    if normalized.endswith("aegis-core/src/scope.rs"):
        rules.append(("scope guard", CORE_TARGET))
    if normalized.endswith("aegis-core/src/runner.rs"):
        rules.append(("process runner", CORE_TARGET))
    if "/aegis-parsers/src/" in normalized:
        rules.append(("parser", PARSER_TARGET))
    return rules


def main() -> int:
    path = sys.argv[1] if len(sys.argv) > 1 else "coverage.json"
    with open(path, encoding="utf-8") as handle:
        document = json.load(handle)

    checked = 0
    failures: list[str] = []
    for export in document.get("data", []):
        for entry in export.get("files", []):
            filename = entry.get("filename", "")
            lines = entry.get("summary", {}).get("lines", {})
            percent = float(lines.get("percent", 0.0))
            count = int(lines.get("count", 0))
            if count == 0:
                continue
            for label, target in rules_for(filename):
                checked += 1
                short = filename.replace("\\", "/").split("/")[-1]
                print(f"{label:14} {short:24} {percent:6.2f}% (target {target:.0f}%)")
                if percent + 1e-9 < target:
                    failures.append(
                        f"{short}: {percent:.2f}% is below the {target:.0f}% target"
                    )

    if checked == 0:
        print("coverage gate: no covered file matched a target", file=sys.stderr)
        return 1
    if failures:
        for failure in failures:
            print(f"coverage gate: {failure}", file=sys.stderr)
        return 1
    print(f"coverage gate: {checked} file(s) met their target")
    return 0


if __name__ == "__main__":
    sys.exit(main())
