"""
SARIF 2.1.0 output, for GitHub code scanning and any other SARIF consumer.

    cf ci --sarif codefence.sarif        # then upload with github/codeql-action/upload-sarif

What is emitted
---------------
* `tool.driver.rules`: the whole rule registry (rules.py), not only the
  ones that fired, so a viewer can show every rule's description/help.
* one `result` per active finding AND per suppressed finding. Suppressed
  ones carry a SARIF `suppressions` entry with the exception's justification
  -- suppression is recorded, never hidden.
* findings matched by the findings baseline are emitted with `baselineState: "unchanged"` and a
  `suppressions` entry that says they are pre-existing; active findings are `baselineState: "new"`
  whenever a baseline is in effect.
* `partialFingerprints["codefence/v1"]` = the finding's fingerprint (CodeFence's own stable identity, for any
  consumer that wants it). NOTE: GitHub code scanning reads ONLY `primaryLocationLineHash`. It does not use this key;
  the `upload-sarif` action computes that hash itself from the checked-out file, so cross-commit alert tracking on
  GitHub is GitHub's, not CodeFence's.
* a physical location for every result. GitHub code scanning requires one,
  but some findings are repo-level (scope, tests failed, new dependency).
  Those are anchored to the first changed file at line 1 and marked
  `properties.locationIsFallback: true` so nothing pretends to be more
  precise than it is.

GitHub's documented ingestion limits (a file over them is REJECTED, not trimmed), enforced here:
  * at most 25,000 results per run   -> lowest-priority results are dropped, and the drop is recorded
  * at most 10 MB gzip per file      -> same, down to a 9.5 MB target
  * (GitHub shows only the top 5,000 results by severity; that is display-only and is not enforced here)
Priority when something must go: active findings (hard-boundary rules and higher severity first), then findings
suppressed by an exception, then findings matched by the baseline (pre-existing, `unchanged`). Truncation never
changes CodeFence's decision or exit code: it only concerns this export, and it is announced in the SARIF
(`invocations[0].toolExecutionNotifications`, `properties.truncated`) and on stderr by `cf ci` / `cf scan`.

Secrets: finding messages only ever contain the already-redacted excerpt.
"""

from __future__ import annotations

import gzip
import json
import os
from typing import Any
from urllib.parse import quote

from codefence import __version__
from codefence.rules import all_rules

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
FINGERPRINT_KEY = "codefence/v1"

# GitHub code scanning ingestion limits (docs: "SARIF support for code scanning"). Over these the upload is rejected.
GITHUB_MAX_RESULTS_PER_RUN = 25_000
GITHUB_MAX_GZIP_BYTES = 10 * 1024 * 1024
GZIP_TARGET_BYTES = 9_500_000            # headroom below the hard limit
MAX_MESSAGE_CHARS = 4_000                # GitHub displays only the first sentence; nothing needs more than this
_LEVEL_RANK = {"error": 0, "warning": 1, "note": 2, "none": 3}

# GitHub assigns a security score per rule, even if result.level varies.
# Keep CF008's existing medium identity. These are representative scores
# within GitHub's bands, not CVSS assessments of individual issues.
_SAST_VARIANTS = {"error": ("CF008-high", "8.0"), "note": ("CF008-low", "2.0")}


def _rule_descriptors(sast_levels: set[str]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for r in all_rules():
        # SARIF requires tags to be unique: a rule whose category is already
        # "security" must not get a second "security" tag.
        tags = list(dict.fromkeys([r.category] + (["security"] if r.security_severity else [])))
        props: dict[str, Any] = {"tags": tags, "suppressible": r.suppressible}
        if r.security_severity:
            props["security-severity"] = r.security_severity
        out.append({
            "id": r.id,
            "name": r.name,
            "shortDescription": {"text": r.summary.split(". ")[0].rstrip(".")},
            "fullDescription": {"text": r.summary},
            "help": {"text": r.remediation, "markdown": f"**{r.name}** — {r.remediation}"},
            "defaultConfiguration": {"level": r.level},
            "properties": props,
        })
    base = next(d for d in out if d["id"] == "CF008")
    for level, (rule_id, score) in _SAST_VARIANTS.items():
        if level in sast_levels:
            out.append({
                **base, "id": rule_id, "name": base["name"] + rule_id.removeprefix("CF008"),
                "defaultConfiguration": {"level": level},
                "properties": {**base["properties"], "security-severity": score, "codefenceRuleId": "CF008"},
            })
    return out


def _clamp(text: Any, limit: int = MAX_MESSAGE_CHARS) -> str:
    text = str(text)
    if len(text) <= limit:
        return text
    return text[: limit - 40].rstrip() + f" … [truncated, {len(text) - limit + 40} more characters]"


def _location(finding: dict[str, Any], fallback_file: str | None) -> tuple[dict[str, Any], bool] | None:
    file = finding.get("file")
    is_fallback = False
    if not file:
        file, is_fallback = fallback_file, True
    if not file:
        return None
    line = finding.get("line") if isinstance(finding.get("line"), int) and finding["line"] > 0 else 1
    loc = {"physicalLocation": {
        # `uri` is a URI reference, not a file path: spaces, '#', '?', '%' and
        # non-ASCII characters must be percent-encoded or consumers will
        # truncate at '#'/'?' or reject the log.
        "artifactLocation": {"uri": quote(file.encode("utf-8", "surrogateescape"), safe="/"), "uriBaseId": "%SRCROOT%"},
        "region": {"startLine": line},
    }}
    return loc, is_fallback


def _result(
    finding: dict[str, Any], rule_index: dict[str, int], fallback_file: str | None,
    baseline_state: str | None = None,
) -> dict[str, Any]:
    rule_id = finding["rule_id"]
    if rule_id == "CF008" and finding["level"] in _SAST_VARIANTS:
        rule_id = _SAST_VARIANTS[finding["level"]][0]
    res: dict[str, Any] = {
        "ruleId": rule_id,
        "ruleIndex": rule_index[rule_id],
        "level": finding["level"],
        "message": {"text": _clamp(finding["message"])},
        "partialFingerprints": {FINGERPRINT_KEY: finding["fingerprint"]},
    }
    if baseline_state:
        res["baselineState"] = baseline_state          # SARIF: new | unchanged | updated | absent
    located = _location(finding, fallback_file)
    if located:
        loc, fallback = located
        res["locations"] = [loc]
        if fallback:
            res["properties"] = {"locationIsFallback": True}
    sup = finding.get("suppression")
    if sup:
        res["suppressions"] = [{
            "kind": "external", "status": "accepted",
            "justification": sup["reason"],
            "properties": {k: v for k, v in sup.items() if k != "reason" and v is not None},
        }]
    return res


def _gzip_size(results: list[dict[str, Any]], descriptors: list[dict[str, Any]]) -> int:
    probe = {"runs": [{"tool": {"driver": {"rules": descriptors}}, "results": results}]}
    return len(gzip.compress(json.dumps(probe, separators=(",", ":")).encode("utf-8"), compresslevel=1))


def _fit_to_github_limits(results: list[dict[str, Any]], descriptors: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    """Drop from the END of `results` (already ordered by priority) until GitHub would accept the file."""
    reason = None
    if len(results) > GITHUB_MAX_RESULTS_PER_RUN:
        reason = f"GitHub rejects more than {GITHUB_MAX_RESULTS_PER_RUN:,} results per run"
        results = results[:GITHUB_MAX_RESULTS_PER_RUN]
    if _gzip_size(results, descriptors) > GZIP_TARGET_BYTES:
        reason = "GitHub rejects SARIF files over 10 MB (gzip)" if reason is None else reason + " and files over 10 MB (gzip)"
        lo, hi = 0, len(results)                  # largest prefix that fits (size is monotonic in the prefix)
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if _gzip_size(results[:mid], descriptors) <= GZIP_TARGET_BYTES:
                lo = mid
            else:
                hi = mid - 1
        results = results[:lo]
    return results, ({"reason": reason} if reason else None)


def build_sarif(result) -> dict[str, Any]:
    """Convert a pipeline ValidationResult into a SARIF 2.1.0 log (a dict)."""
    findings = result.findings
    changed = findings.get("changed_files") or []
    fallback_file = changed[0] if changed else None

    active = findings.get("rule_findings", [])
    suppressed = findings.get("suppressed_findings", [])
    baselined = findings.get("baselined_findings", [])
    descriptors = _rule_descriptors({f["level"] for group in (active, suppressed, baselined)
                                     for f in group if f["rule_id"] == "CF008"})
    rule_index = {d["id"]: i for i, d in enumerate(descriptors)}
    has_baseline = (findings.get("baseline") or {}).get("status") in ("committed", "working-tree-trusted")
    hard_boundary = {r.id for r in all_rules() if not r.suppressible}

    def _priority(f: dict[str, Any]) -> tuple[int, int]:
        # hard-boundary rules first, then by severity; sorted() is stable, so equal priority keeps scan order
        return (0 if f["rule_id"] in hard_boundary else 1, _LEVEL_RANK.get(f.get("level") or "", 3))

    active = sorted(active, key=_priority)
    results = [_result(f, rule_index, fallback_file, "new" if has_baseline else None) for f in active]
    results += [_result(f, rule_index, fallback_file, "new" if has_baseline else None) for f in suppressed]
    # Baselined findings are listed, never dropped: marked pre-existing (`unchanged`) and carrying an
    # explicit suppression whose justification says why, so a consumer cannot mistake them for accepted risk.
    for f in baselined:
        r = _result(f, rule_index, fallback_file, "unchanged")
        r["suppressions"] = [{
            "kind": "external", "status": "accepted",
            "justification": "Pre-existing finding recorded in the CodeFence findings baseline (.codefence/baseline.json); "
                             "not a new problem, and not a judgement that it is acceptable.",
            "properties": {"source": "baseline"},
        }]
        results.append(r)

    total = len(results)
    results, truncation = _fit_to_github_limits(results, descriptors)

    ran_ok = "rule_findings" in findings    # absent => pipeline refused to run (e.g. not a git repo)
    invocation: dict[str, Any] = {
        "executionSuccessful": ran_ok,
        "properties": {"decision": result.decision},
    }
    if not ran_ok:
        invocation["toolExecutionNotifications"] = [
            {"level": "error", "message": {"text": reason}} for reason in (result.reasons or ["CodeFence did not run."])
        ]
    if truncation:
        invocation["properties"]["truncated"] = {"total_findings": total, "exported": len(results), **truncation}
        invocation.setdefault("toolExecutionNotifications", []).append({
            "level": "warning",
            "message": {"text": f"SARIF export truncated: {len(results)} of {total} findings written because {truncation['reason']}. "
                                "Dropped lowest priority first (baselined, then suppressed, then lowest-severity active). "
                                "The CodeFence decision and exit code are unaffected; use `cf scan --json` for the complete list."},
        })

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [{
            "tool": {"driver": {
                "name": "CodeFence", "version": __version__, "semanticVersion": __version__,
                "rules": descriptors,
            }},
            "results": results,
            "invocations": [invocation],
        }],
    }


def write_sarif(path: str, result) -> dict[str, Any] | None:
    """Write the SARIF log to `path` atomically. Returns the truncation record if the export had to be cut, else None."""
    doc = build_sarif(result)
    return_value = (doc["runs"][0]["invocations"][0].get("properties") or {}).get("truncated")
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2)
        fh.write("\n")
    os.replace(tmp, path)
    return return_value
