"""Report Generation Module: detailed, exportable PDF code review report."""
import ast
import re
from collections import Counter
from datetime import datetime

import javalang
from fpdf import FPDF
from fpdf.fonts import FontFace

from agents.fixer import corrected_file
from agents.analysis import _block_length
from agents.models import SEVERITY, health_score
from agents.security import RULES as SEC_RULES
from agents.orchestrator import detect

RGB = {"Critical": (220, 38, 38), "High": (234, 88, 12), "Medium": (217, 119, 6), "Low": (37, 99, 235)}
EFFORT = {"Critical": 60, "High": 45, "Medium": 30, "Low": 15}  # indicative minutes per finding
PHASES = [("Phase 1 - Fix immediately", "Critical"), ("Phase 2 - Fix this sprint", "High"),
          ("Phase 3 - Plan for next sprint", "Medium"), ("Phase 4 - Backlog", "Low")]
SECTIONS = ["Executive Summary", "PR Summary", "Scope and Methodology", "Code Metrics", "Severity Breakdown", "Code Quality Assessment",
            "Security Risk Analysis", "OWASP Top 10 Coverage", "Remediation Roadmap", "Secure Coding Recommendations",
            "Detailed Findings", "Fix Verification"]
QUALITY = [("QLT01", "Too many parameters", "pj"), ("QLT02", "High cyclomatic complexity", "pj"), ("QLT03", "Overly long function", "pj"),
           ("QLT04", "Mutable default argument", "p"), ("QLT05", "Bare or empty exception handler", "pj"), ("QLT06", "God class (too many methods)", "pj"),
           ("QLT07", "Wildcard import", "pj"), ("QLT08", "Console output instead of logging", "j"), ("QLT09", "String compared with ==", "j")]
OWASP = {"A01 Broken Access Control": ["SEC09"], "A02 Cryptographic Failures": ["SEC06", "SEC07"],
         "A03 Injection": ["SEC01", "SEC03", "SEC04", "SEC10"], "A04 Insecure Design": [], "A05 Security Misconfiguration": ["SEC08"],
         "A06 Vulnerable and Outdated Components": [], "A07 Authentication Failures": ["SEC02"],
         "A08 Software and Data Integrity Failures": ["SEC05"], "A09 Logging and Monitoring Failures": [],
         "A10 Server-Side Request Forgery": []}
PRACTICES = {"python": ["Use parameterized queries and subprocess argument lists; never build commands or SQL by joining strings.",
                        "Read secrets with os.environ or a secret manager and keep .env out of version control.",
                        "Avoid eval, exec and pickle on untrusted data; prefer json and ast.literal_eval.",
                        "Catch specific exceptions, log them, and use 'with' for files and connections."],
             "java": ["Use PreparedStatement for all SQL and ProcessBuilder with separate arguments for commands.",
                      "Load secrets from System.getenv or a vault; use SHA-256 or bcrypt instead of MD5 and SHA-1.",
                      "Compare strings with equals(), log with a logger, and never leave a catch block empty.",
                      "Close resources with try-with-resources and encode all output written to web pages."]}
GENERAL = ["Validate and encode input and output at every trust boundary.", "Keep methods short (under about 50 lines) and complexity at 10 or less.",
           "Add automated tests for every fixed vulnerability so it cannot return.", "Run this review automatically on every pull request.",
           "Keep dependencies updated and review them for known vulnerabilities."]
GLOSSARY = [("OWASP Top 10", "A widely used list of the most critical web application security risks."),
            ("CWE", "Common Weakness Enumeration: a numbered catalogue of software weakness types."),
            ("Cyclomatic complexity", "The number of independent paths through a function; high values are hard to test."),
            ("Code smell", "A sign of poor design that is not a bug yet but makes code harder to maintain."),
            ("Health score", "100 minus severity penalties; repeats of one rule cost a third."),
            ("Remediation", "The change that removes a finding, such as a corrected line of code.")]
RISK = {  # rule: (CWE, impact, example attack)
    "SEC01": ("CWE-89", "An attacker can read, change or delete database data.", "Input like ' OR '1'='1 returns every row."),
    "SEC02": ("CWE-798", "Anyone who can read the repository can use the credential.", "A leaked key is used to call private or paid services."),
    "SEC03": ("CWE-95", "Input can run as program code on the server.", "A request carrying __import__('os').system(...) runs commands."),
    "SEC04": ("CWE-78", "Input can run operating system commands.", "A value such as '; rm -rf /' is appended to the command."),
    "SEC05": ("CWE-502", "Untrusted data can run code while it is loaded.", "A crafted pickle file executes code when opened."),
    "SEC06": ("CWE-327", "Hashes or ciphers can be broken or forged quickly.", "Stolen MD5 password hashes are reversed with lookup tables."),
    "SEC07": ("CWE-295", "Connections can be intercepted and altered.", "A man-in-the-middle presents a fake certificate."),
    "SEC08": ("CWE-489", "Debug pages expose code and can allow remote code execution.", "The interactive debugger is reachable from the internet."),
    "SEC09": ("CWE-352", "Other sites can trigger actions as a logged-in user.", "A hidden form submits a transfer from the victim's browser."),
    "SEC10": ("CWE-79", "Injected scripts run in other users' browsers.", "A script in a name field steals session cookies."),
}
SECRET = re.compile(r"""(?i)(\b\w*(?:password|passwd|secret|api_?key|token)\w*\s*=\s*)(["'])[^"']*\2""")


def safe(text):
    return str(text).replace("\t", "    ").encode("latin-1", "replace").decode("latin-1")


def rating(score):
    return "Excellent" if score >= 90 else "Good" if score >= 75 else "Fair" if score >= 50 else "Poor"


def metrics(code, language):
    lines = code.splitlines()
    blank = sum(not x.strip() for x in lines)
    comments = sum(x.strip().startswith(("#", "//", "/*", "*")) for x in lines)
    funcs = classes = 0
    try:
        if language == "java":
            tree = javalang.parse.parse(code)
            funcs = sum(1 for _ in tree.filter(javalang.tree.MethodDeclaration))
            classes = sum(1 for _ in tree.filter(javalang.tree.ClassDeclaration))
        else:
            nodes = list(ast.walk(ast.parse(code)))
            funcs = sum(isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) for n in nodes)
            classes = sum(isinstance(n, ast.ClassDef) for n in nodes)
    except Exception:
        pass
    return {"lines": len(lines), "code": len(lines) - blank - comments, "blank": blank, "comments": comments,
            "functions": funcs, "classes": classes}


def functions(code, language):
    out = []
    try:
        if language == "java":
            T, lines = javalang.tree, code.splitlines()
            kinds = (T.IfStatement, T.ForStatement, T.WhileStatement, T.DoStatement, T.CatchClause, T.TernaryExpression, T.SwitchStatementCase)
            for _, m in javalang.parse.parse(code).filter(T.MethodDeclaration):
                cc = 1 + sum(isinstance(x, kinds) or (isinstance(x, T.BinaryOperation) and x.operator in ("&&", "||")) for _, x in m)
                out.append((m.name, m.position.line, _block_length(lines, m.position.line), len(m.parameters), cc))
        else:
            kinds = (ast.If, ast.For, ast.While, ast.ExceptHandler, ast.IfExp, ast.comprehension)
            for n in ast.walk(ast.parse(code)):
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    cc = 1 + sum(isinstance(x, kinds) for x in ast.walk(n)) + sum(len(x.values) - 1 for x in ast.walk(n) if isinstance(x, ast.BoolOp))
                    params = [a for a in n.args.posonlyargs + n.args.args + n.args.kwonlyargs if a.arg not in ("self", "cls")]
                    out.append((n.name, n.lineno, n.end_lineno - n.lineno + 1, len(params), cc))
    except Exception:
        pass
    return sorted(out, key=lambda row: -row[4])


class Report(FPDF):
    def footer(self):
        self.set_y(-12)
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(120)
        self.cell(0, 8, f"CodeGuard AI code review report - page {self.page_no()} of {{nb}}", align="C")

    def h1(self, text):
        self.ln(4)
        self.set_font("Helvetica", "B", 14)
        self.set_text_color(49, 46, 129)
        self.cell(0, 9, safe(text), new_x="LMARGIN", new_y="NEXT")
        self.set_draw_color(79, 70, 229)
        self.line(self.l_margin, self.get_y(), self.w - self.r_margin, self.get_y())
        self.ln(2)
        self.set_text_color(0)

    def para(self, text, font="Helvetica", size=10, style="", fill=False):
        self.set_font(font, style, size)
        self.multi_cell(0, 5.5, safe(text), new_x="LMARGIN", new_y="NEXT", wrapmode="CHAR" if font == "Courier" else "WORD", fill=fill)

    def grid(self, widths, rows):
        self.set_font("Helvetica", "", 9)
        self.set_text_color(0)
        self.set_fill_color(255, 255, 255)
        with self.table(col_widths=widths, line_height=5.5, text_align="LEFT",
                        headings_style=FontFace(emphasis="BOLD", fill_color=(238, 242, 255))) as t:
            for r in rows:
                row = t.row()
                for c in r:
                    text, color = c if isinstance(c, tuple) else (c, None)
                    row.cell(safe(text), style=FontFace(color=color, emphasis="BOLD") if color else None)
        self.ln(2)


def _excerpt(code, line):
    lines = code.splitlines()
    out = []
    for i in range(max(1, line - 2), min(len(lines), line + 2) + 1):
        text = SECRET.sub(r"\1\2***\2", lines[i - 1])
        out.append(("%s %4d | %s") % (">>" if i == line else "  ", i, text))
    return "\n".join(out)


def build_pdf(filename, language, findings, fixes=None, code=""):
    score = health_score(findings)
    security = health_score([f for f in findings if f.agent == "Security"])
    quality = health_score([f for f in findings if f.agent != "Security"])
    counts, n = Counter(f.severity for f in findings), len(findings)
    bad = counts["Critical"] or counts["High"]
    verdict = "Changes requested" if bad else "Approved with suggestions" if findings else "No issues detected"
    fixed, auto = corrected_file(code, language, findings) if code else (code, fixes or {})
    after = None
    try:
        after = detect(fixed, language) if code and auto else None
    except Exception:
        pass
    m = metrics(code, language) if code else None
    minutes = sum(EFFORT[f.severity] for f in findings)

    pdf = Report(format="A4")
    pdf.set_margins(15, 15, 15)
    pdf.alias_nb_pages()
    pdf.set_auto_page_break(True, 16)
    pdf.add_page()
    pdf.set_fill_color(49, 46, 129)
    pdf.rect(0, 0, 210, 52, "F")
    pdf.set_xy(15, 14)
    pdf.set_font("Helvetica", "B", 26)
    pdf.set_text_color(255)
    pdf.cell(0, 11, "Code Review Report", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 11)
    pdf.cell(0, 7, safe(f"{filename}  |  {language.title()}  |  {datetime.now():%d %b %Y}"), new_x="LMARGIN", new_y="NEXT")
    pdf.cell(0, 7, "Multi-agent security and code quality analysis by CodeGuard AI")
    pdf.set_xy(15, 62)
    pdf.set_text_color(0)
    pdf.set_font("Helvetica", "B", 16)
    pdf.cell(0, 9, f"Verdict: {verdict}", new_x="LMARGIN", new_y="NEXT")
    pdf.ln(2)
    y0 = pdf.get_y()
    for i, (label, value) in enumerate((("Health score", score), ("Security", security), ("Quality", quality))):
        x = 15 + i * 60
        pdf.set_fill_color(244, 246, 251)
        pdf.rect(x, y0, 56, 28, "F")
        pdf.set_text_color(100); pdf.set_font("Helvetica", "", 9)
        pdf.set_xy(x + 4, y0 + 3); pdf.cell(48, 5, label.upper())
        pdf.set_text_color(0); pdf.set_font("Helvetica", "B", 20)
        pdf.set_xy(x + 4, y0 + 9); pdf.cell(48, 9, f"{value}/100")
        pdf.set_font("Helvetica", "", 9)
        pdf.set_xy(x + 4, y0 + 20); pdf.cell(48, 5, rating(value))
    pdf.set_xy(15, y0 + 38)
    pdf.h1("1. Executive Summary")
    top = findings[:3]
    pdf.para(f"Verdict: {verdict}. The submitted {language} file ({m['lines'] if m else 'n/a'} lines) has an overall health "
             f"score of {score}/100 ({rating(score)}). {n} findings were detected: "
             f"{sum(f.agent == 'Security' for f in findings)} security and {sum(f.agent != 'Security' for f in findings)} "
             f"code quality ({counts['Critical']} critical, {counts['High']} high, {counts['Medium']} medium, {counts['Low']} low). "
             f"{len(auto)} can be corrected automatically. Estimated manual effort to clear all findings: about "
             f"{minutes // 60} h {minutes % 60} min (indicative).")
    if top:
        pdf.para("Top risks to address first:", style="B")
        for f in top:
            pdf.para(f"- [{f.severity}] {f.title} at line {f.line} ({f.category})")
    pdf.para("Recommendation: " + ("do not merge until Critical and High findings are fixed." if bad else
             "safe to merge after reviewing the suggestions." if findings else "no action required from the current rules."))

    pdf.h1("2. PR Summary")
    blockers = [f for f in findings if f.severity in ("Critical", "High")]
    pdf.para(f"Decision: {verdict}. " + (f"{len(blockers)} blocking finding(s) (Critical or High) must be fixed before this change is merged, "
             "because they can lead to code execution, data loss or leaked credentials. " if blockers else
             "No Critical or High findings, so nothing blocks the merge. " if findings else "Nothing was detected. ") +
             f"{n - len(blockers)} other finding(s) do not block the merge but should be scheduled. Projected health score after all "
             f"fixes: 100/100 (now {score}/100).")
    if findings:
        pdf.grid((10, 15, 24, 55, 14, 62), [("#", "ID", "Severity", "Issue", "Line", "Required change")] +
                 [(i, f.id, (f.severity, RGB[f.severity]), f.title, f.line, f.advice) for i, f in enumerate(findings[:12], 1)])
        if n > 12:
            pdf.para(f"{n - 12} more findings are listed in section 11.", size=9, style="I")
    pdf.para("Merge checklist:", style="B")
    for item in ["Fix and re-analyse all Critical and High findings (use Verify fix on the dashboard).",
                 "Remove any hardcoded secret from the code and rotate it if it was ever committed." if any(f.rule == "SEC02" for f in findings)
                 else "Confirm no secrets or credentials are present in the change.",
                 "Run the code and existing tests after applying corrections.", "Add Medium and Low findings to the backlog."]:
        pdf.para("- " + item)

    pdf.h1("3. Scope and Methodology")
    pdf.para("Pipeline: code submission and syntax validation; the Code Analysis Agent (complexity, design and practice "
             "checks) and the Security Vulnerability Agent (OWASP-style pattern rules) run in parallel; findings are merged "
             "and sorted by severity; the Remediation Agent adds explanations and corrected code using the secure coding "
             "knowledge base; the PR Summary Agent and this report compile the result.")
    pdf.para("Scoring: start at 100 and subtract per finding - Critical 25, High 15, Medium 7, Low 3. A repeat of the same "
             "rule costs one third. Bands: 90+ Excellent, 75+ Good, 50+ Fair, below 50 Poor.")

    pdf.h1("4. Code Metrics")
    if m:
        density = n / max(m["code"], 1) * 100
        pdf.grid((90, 90), [("Metric", "Value"), ("Total lines", m["lines"]), ("Code lines", m["code"]), ("Blank lines", m["blank"]),
                             ("Comment lines", m["comments"]), ("Functions / methods", m["functions"]), ("Classes", m["classes"]),
                             ("Findings per 100 code lines", f"{density:.1f}")])
        fn = functions(code, language)
        if fn:
            pdf.para("Function-level metrics (highest complexity first, up to 15):", style="B")
            pdf.grid((60, 20, 30, 30, 40), [("Function", "Line", "Length", "Parameters", "Complexity")] +
                     [(a, b, c, d, f"{e}" + (" (high)" if e > 10 else "")) for a, b, c, d, e in fn[:15]])
    else:
        pdf.para("Code metrics were not available for this report.")

    pdf.add_page()
    pdf.h1("5. Severity Breakdown")
    pdf.grid((40, 25, 25, 90), [("Severity", "Count", "Share", "Score penalty each")] +
              [((s, RGB[s]), counts[s], f"{counts[s] / max(n, 1):.0%}", SEVERITY[s]) for s in SEVERITY])
    y = pdf.get_y()
    for s in SEVERITY:
        w = 120 * counts[s] / max(n, 1)
        pdf.set_fill_color(*RGB[s])
        pdf.rect(15 + sum(120 * counts[x] / max(n, 1) for x in list(SEVERITY)[:list(SEVERITY).index(s)]), y, w, 6, "F")
    pdf.set_y(y + 12)
    by_agent = Counter(f.agent for f in findings)
    pdf.grid((90, 90), [("Detected by", "Findings")] + [(a, c) for a, c in by_agent.items()])
    pdf.grid((120, 60), [("Category (OWASP / quality)", "Findings")] + Counter(f.category for f in findings).most_common())

    pdf.h1("6. Code Quality Assessment")
    pdf.grid((60, 30, 90), [("Area", "Score", "Rating"), ("Overall health", f"{score}/100", rating(score)),
                             ("Security", f"{security}/100", rating(security)), ("Code quality", f"{quality}/100", rating(quality))])
    meaning = {"Excellent": "few or no issues; keep current practices.", "Good": "minor issues; fix during normal work.",
               "Fair": "notable issues that should be scheduled soon.", "Poor": "serious problems; fix before release."}
    pdf.para(f"Interpretation: the overall rating is {rating(score)}, meaning {meaning[rating(score)]}")
    hot = Counter(f.line for f in findings).most_common(3)
    if hot and hot[0][1] > 1:
        pdf.para("Hotspot lines with several findings: " + ", ".join(f"line {l} ({c})" for l, c in hot if c > 1) + ".")

    pdf.add_page()
    pdf.h1("7. Security Risk Analysis")
    sec_rules = sorted({f.rule for f in findings if f.rule in RISK})
    if not sec_rules:
        pdf.para("No security rules were triggered.")
    for rule in sec_rules:
        cwe, impact, attack = RISK[rule]
        hits = [f for f in findings if f.rule == rule]
        pdf.para(f"{hits[0].title} - {cwe} - {hits[0].category} - {len(hits)} occurrence(s) at line(s) "
                 f"{', '.join(str(f.line) for f in hits)}", style="B")
        pdf.para(f"Impact: {impact}\nExample attack: {attack}\nFix: {hits[0].advice}")
        pdf.ln(1)

    pdf.h1("8. OWASP Top 10 Coverage")
    rows = [("OWASP category", "Rules", "Result")]
    for cat, rules in OWASP.items():
        hit = sum(1 for f in findings if f.rule in rules)
        rows.append((cat, ", ".join(rules) or "-", ((f"{hit} finding(s)", RGB["High"]) if hit else "Checked, clear") if rules else "Not covered by automated rules"))
    pdf.grid((85, 35, 60), rows)

    pdf.add_page()
    pdf.h1("9. Remediation Roadmap")
    for title, sev in PHASES:
        items = [f for f in findings if f.severity == sev]
        pdf.set_font("Helvetica", "B", 11); pdf.set_text_color(*RGB[sev])
        pdf.cell(0, 7, safe(f"{title} - {len(items)} item(s), about {len(items) * EFFORT[sev]} min"), new_x="LMARGIN", new_y="NEXT")
        pdf.set_text_color(0)
        for f in items:
            pdf.para(f"- {f.id} {f.title} (line {f.line}): {f.advice}")
        if not items:
            pdf.para("- Nothing in this phase.")
    pdf.para(f"Total indicative effort: {minutes // 60} h {minutes % 60} min. Projected score after all fixes: 100/100.", style="B")

    pdf.h1("10. Secure Coding Recommendations")
    pdf.para(f"Practices for {language.title()} code:", style="B")
    for p in PRACTICES.get(language, []) + GENERAL:
        pdf.para("- " + p)

    pdf.add_page()
    pdf.h1("11. Detailed Findings")
    for f in findings:
        pdf.set_font("Helvetica", "B", 11); pdf.set_text_color(*RGB[f.severity])
        pdf.cell(0, 7, safe(f"{f.id}  [{f.severity.upper()}]  {f.title}  - line {f.line}"), new_x="LMARGIN", new_y="NEXT")
        pdf.set_text_color(0)
        cwe = RISK.get(f.rule, ("", "", ""))[0]
        pdf.para(f"Category: {f.category} | Found by: {f.agent}" + (f" | {cwe}" if cwe else "") + f" | Effort: about {EFFORT[f.severity]} min", size=9)
        pdf.set_fill_color(244, 246, 251)
        pdf.para(_excerpt(code, f.line) if code else f"{f.line}: {f.snippet}", "Courier", 8, fill=True)
        pdf.para(f"Why / how to fix: {f.explanation}")
        fix = auto.get(f.id)
        if fix or f.example:
            pdf.para(("Corrected line: " if fix else "Example fix: ") + (fix or f.example), "Courier", 8)
        if f.references:
            pdf.para("References: " + "; ".join(f.references), size=8, style="I")
        pdf.ln(2)
    if not findings:
        pdf.para("No findings were detected by the current rules.")

    pdf.add_page()
    pdf.h1("12. Fix Verification")
    if after is None:
        pdf.para("No automatic corrections were available, so there is nothing to verify. All fixes are manual.")
    else:
        pdf.para(f"Safe automatic corrections were applied to {len(auto)} of {n} findings and the file was analysed again: "
                 f"{n} findings before, {len(after)} after; health score {score} to {health_score(after)}. "
                 "Run the corrected code and your tests before using it.")
        pdf.grid((20, 160), [("Finding", "Corrected line")] + [(fid, line) for fid, line in auto.items()])

    pdf.h1("Appendix A: Checks performed")
    found = Counter(f.rule for f in findings)
    checks = [(rid, title, sev, f"x{found[rid]}" if found[rid] else "Clear") for rid, langs, _, title, sev, _, _, _ in SEC_RULES if language[0] in langs]
    checks += [(rid, title, "Varies", f"x{found[rid]}" if found[rid] else "Clear") for rid, title, langs in QUALITY if language[0] in langs]
    pdf.grid((22, 100, 28, 30), [("Rule", "Check", "Severity", "Result")] + [(a, b, c, (d, RGB["High"]) if d != "Clear" else d) for a, b, c, d in checks])
    pdf.h1("Appendix B: Glossary")
    pdf.grid((45, 135), [("Term", "Meaning")] + GLOSSARY)
    pdf.h1("Appendix C: Limitations")
    pdf.para("Limitations: only the submitted code is analysed. Detection is rule-based and line-based, so it can miss "
             "multi-line patterns, data flow, undefined variables, sensitive logging and unclosed resources. Effort "
             "figures are rough estimates. Automatic corrections cover simple one-line cases. Review every suggested "
             "change before using it.", size=9, style="I")
    return bytes(pdf.output())
