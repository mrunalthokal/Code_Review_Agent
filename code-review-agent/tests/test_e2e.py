"""End-to-end validation. Run: python -m tests.test_e2e   (writes docs/TEST_RESULTS.md)"""
import ast
import io
from collections import defaultdict
from pathlib import Path

import javalang

from agents.fixer import corrected_file
from agents.orchestrator import detect, review
from agents.report import SECTIONS, build_pdf
from agents.retrieval import retrieve
from config import BASE_DIR
from modules.code_submission import process_submission
from rag.pipeline import build_index, get_store
from tests.test_detection import EXPECTED

TIER = {"simple": "vulnerable.py", "medium": "ReportService.java", "complex": "complex_app.py"}
RAG_QUERIES = [  # query -> knowledge files that should answer it
    ("How do I prevent SQL injection in Java?", {"injection_xss_csrf.md", "java_secure_coding.md"}),
    ("hardcoded API key in source code", {"secrets_auth.md"}),
    ("why is pickle deserialization unsafe in python", {"python_secure_coding.md", "owasp_top10.md"}),
    ("MD5 is a weak hash for passwords", {"owasp_top10.md", "secrets_auth.md", "python_secure_coding.md", "java_secure_coding.md"}),
    ("cross-site scripting output encoding", {"injection_xss_csrf.md"}),
    ("CSRF token protection for forms", {"injection_xss_csrf.md"}),
    ("function with too many parameters", {"code_smells_best_practices.md"}),
    ("empty catch block exception handling", {"code_smells_best_practices.md", "java_secure_coding.md"}),
]


def lang(path):
    return "java" if path.suffix == ".java" else "python"


def syntax_ok(code, language):
    try:
        javalang.parse.parse(code) if language == "java" else ast.parse(code)
        return True
    except Exception:
        return False


def pdf_text(data):
    try:
        from pypdf import PdfReader
        return "\n".join(p.extract_text() for p in PdfReader(io.BytesIO(data)).pages)
    except ImportError:
        return None


def main():
    if not get_store().count():
        build_index()
    rows, tp = [], [0, 0, 0]
    for name, want in EXPECTED.items():
        path = BASE_DIR / "sample_code" / name
        code, language = path.read_text(encoding="utf-8"), lang(path)
        sub = process_submission(code, name, language)
        res = review(sub)
        got = {f.rule for f in res["findings"]}
        tp = [tp[0] + len(got & want), tp[1] + len(got - want), tp[2] + len(want - got)]
        fixed, fixes = corrected_file(code, language, res["findings"])
        after = len(detect(fixed, language)) if syntax_ok(fixed, language) else None
        covered = sum(1 for f in res["findings"] if f.id in fixes or f.example)
        pdf = build_pdf(name, language, res["findings"], fixes, code)
        text = pdf_text(pdf)
        complete = None if text is None else all(s.split(". ")[-1] in text for s in SECTIONS)
        rows.append(dict(name=name, n=len(res["findings"]), missed=sorted(want - got), extra=sorted(got - want),
                         score=res["score"], valid=syntax_ok(fixed, language), before=len(res["findings"]), after=after,
                         covered=covered, pdf_ok=pdf[:4] == b"%PDF", complete=complete))
    prec, rec = tp[0] / max(tp[0] + tp[1], 1), tp[0] / max(tp[0] + tp[2], 1)

    sev = defaultdict(set)
    for name in EXPECTED:
        p = BASE_DIR / "sample_code" / name
        for f in detect(p.read_text(encoding="utf-8"), lang(p)):
            sev[f.rule].add(f.severity)
    inconsistent = {r: sorted(s) for r, s in sev.items() if len(s) > 1}

    def hit(vector_only, k):
        return sum(any(h["source"] in ok for h in retrieve(q, k, vector_only)) for q, ok in RAG_QUERIES) / len(RAG_QUERIES)
    rag = {"vector top-1": hit(True, 1), "hybrid top-1": hit(False, 1), "vector top-4": hit(True, 4), "hybrid top-4": hit(False, 4)}

    out = ["# End-to-end test results (auto-generated)", "", f"Detection over {len(rows)} samples: precision {prec:.0%}, recall {rec:.0%}.",
           "", "| Sample | Findings | Health | Missed | Extra | Fixed file valid | Findings after fix | Fix coverage | PDF | PDF sections |", "|---|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        out.append(f"| {r['name']} | {r['n']} | {r['score']} | {r['missed'] or '-'} | {r['extra'] or '-'} | {r['valid']} | {r['after']} | "
                   f"{r['covered']}/{r['n']} | {r['pdf_ok']} | {r['complete']} |")
    out += ["", f"Severity consistency (same rule, different severity): {inconsistent or 'none'}",
            "", "| RAG retrieval (hit rate on 8 queries) | |", "|---|---|"] + [f"| {k} | {v:.0%} |" for k, v in rag.items()]
    Path(BASE_DIR / "docs" / "TEST_RESULTS.md").write_text("\n".join(out) + "\n", encoding="utf-8")
    print("\n".join(out))
    assert prec >= .9 and rec >= .9, "detection below 90%"
    assert all(r["pdf_ok"] and r["valid"] for r in rows), "pdf or corrected file invalid"
    assert all(r["complete"] in (True, None) for r in rows), "report section missing"
    assert not inconsistent or set(inconsistent) <= {"QLT02"}, "severity inconsistent"


if __name__ == "__main__":
    main()
