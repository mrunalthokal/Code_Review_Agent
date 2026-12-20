"""PR Summary Agent: a pull-request style review description."""
from collections import Counter

from agents.models import SEVERITY, rating


def pr_summary(filename, findings, score):
    counts = Counter(f.severity for f in findings)
    blockers = [f for f in findings if f.severity in ("Critical", "High")]
    others = [f for f in findings if f.severity not in ("Critical", "High")]
    security = sum(f.agent == "Security" for f in findings)
    icon, verdict = ("🔴", "Changes requested") if blockers else ("🟡", "Approved with suggestions") if findings else ("🟢", "No issues detected")
    out = ["# PR Summary", "", "| Field | Details |", "|---|---|", f"| **File** | `{filename}` |", f"| **Verdict** | {icon} {verdict} |",
           f"| **Health score** | {score}/100 ({rating(score)}) |",
           f"| **Findings** | {len(findings)} total: {security} security, {len(findings) - security} quality |", "",
           "## Overview",
           (f"This change has **{len(blockers)} blocking issue(s)** (Critical or High) that must be fixed before merge. "
            f"{len(others)} other finding(s) are suggestions." if blockers else
            f"No blocking issues. {len(others)} suggestion(s) can be handled after merge." if findings else
            "The scanner found nothing to report. Run the tests before merging."),
           "", "## Severity Breakdown", "| Severity | Count | Merge impact |", "|---|---|---|"]
    out += [f"| {s} | {counts[s]} | {'Blocks merge' if s in ('Critical', 'High') else 'Suggestion'} |" for s in SEVERITY]
    out += ["", "## Blocking Issues (fix before merge)"]
    out += [f"{i}. **{f.id} · {f.severity}** · {f.title} (line {f.line}). Fix: {f.advice}" for i, f in enumerate(blockers, 1)] or ["None."]
    out += ["", "## Suggestions (non-blocking)"]
    out += [f"{i}. **{f.id} · {f.severity}** · {f.title} (line {f.line}). {f.advice}" for i, f in enumerate(others, 1)] or ["None."]
    out += ["", "## Merge Checklist",
            f"- [{'x' if not blockers else ' '}] All Critical and High findings fixed and re-analysed",
            "- [ ] Corrected code reviewed, run and tested", "- [ ] Secrets removed from code and rotated if they were exposed",
            f"- [{'x' if not others else ' '}] Medium and Low findings fixed or added to the backlog", "",
            "## Reviewer Decision",
            f"**{verdict}.** " + ("Please fix the blocking issues and request a new review." if blockers else
                                  "Safe to merge after reading the suggestions." if findings else "Ready to merge once tests pass.")]
    return "\n".join(out)
