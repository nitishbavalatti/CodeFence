"""Display-only summaries over the static validation result."""
from codefence.exitcodes import JSON_SCHEMA_VERSION


def domain_report(result, facts, relevance):
    summary = result.findings.get("readiness", {})
    active = result.findings.get("rule_findings", [])
    problems = list(summary.get("problems", ()))
    notes = list(summary.get("notes", ()))
    if result.error_kind or not summary:
        problems.extend(result.reasons or ["No scan data"])
    if any(f["rule_id"] == "CF013" for f in active):
        problems.append("One or more checks incomplete (CF013)")
    completed = set(summary.get("completed_rules", ()))
    rows = []
    for item in relevance:
        domain = item.domain
        ids = set(domain.assessed_by)
        findings = [f for f in active if f["rule_id"] in ids]
        ran = sorted(ids & completed)
        unavailable = [s for s in notes if "not assessed" in s and s.split()[0] in ids]
        score = None
        if not ids:
            status = "unassessable"
        elif problems or unavailable or any("disabled by policy" in n for n in notes):
            status = "not assessed"
        elif findings:
            status = "applicable"
            score = max(0, 100 - sum({"note": 5, "warning": 15, "error": 30}.get(f["level"], 15)
                                     for f in findings))
        elif item.relevance == "not-applicable":
            status = "not applicable"
        elif ran:
            status = "partial"
        else:
            status = "not assessed"
        rows.append({"domain": domain.id, "name": domain.name, "status": status,
                     "relevance": item.relevance, "reasons": item.reasons, "score": score,
                     "completed_rules": ran, "evidence": findings, "limits": domain.note,
                     "unavailable": unavailable})
    return {"schema_version": JSON_SCHEMA_VERSION, "decision": result.decision,
            "scope": "Static change analysis only. Tests, coverage and LLM review were not run.",
            "facts": facts, "domains": rows, "problems": problems, "notes": notes,
            "decision_reasons": result.reasons,
            "suppressed": result.findings.get("suppressed_findings", []),
            "baselined": result.findings.get("baselined_findings", [])}


def render(report):
    lines = [report["decision"], report["scope"], "A dash means insufficient evidence to score."]
    lines.extend(report["problems"] + report["notes"])
    for row in report["domains"]:
        score = "-" if row["score"] is None else row["score"]
        lines.append(f"{row['domain']:<5} {row['relevance']:<14} {row['status']:<16} {score:>3}  {row['name']}")
        for finding in row["evidence"]:
            lines.append(f"      {finding['rule_id']} {finding['level']}  {finding['evidence']}")
        lines.append("      " + row["limits"])
    lines.extend(report["decision_reasons"])
    return "\n".join(lines)
