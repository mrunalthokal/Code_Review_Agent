import html
from pathlib import Path

import streamlit as st

from agents import export, report
from agents.report import EFFORT, PHASES
from agents.assistant import answer_stream
from agents.fixer import corrected_file
from agents import llm
from agents.models import health_score
from agents.orchestrator import review
from config import BASE_DIR
from modules import charts
from modules.code_submission import process_submission, process_upload
from rag.pipeline import build_index, get_store

st.set_page_config(page_title="CodeGuard AI · Code Review & Security", page_icon="🛡️", layout="wide")
state = st.session_state
state.setdefault("chat", [])
state.setdefault("code", "")
state.setdefault("filename", "pasted_code")
SEV = {"Critical": "#dc2626", "High": "#ea580c", "Medium": "#d97706", "Low": "#2563eb"}
esc = html.escape

CSS_BODY = """
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap');
html, body, [class*="css"], .stMarkdown, button, input, textarea {font-family:'Inter',sans-serif !important}
.stApp, [data-testid="stAppViewContainer"], [data-testid="stMain"] {background:var(--bg) !important; color:var(--text)}
#MainMenu, footer, header {visibility:hidden}
.block-container {padding:1.2rem 2.5rem 3rem; max-width:1500px}
[data-testid="stMarkdownContainer"] p, [data-testid="stMarkdownContainer"] li, [data-testid="stMarkdownContainer"] td, [data-testid="stMarkdownContainer"] th,
[data-testid="stWidgetLabel"] p, .stRadio label p, [data-testid="stExpander"] summary p, button[role="tab"] p, [data-testid="stFileUploaderDropzone"] small {color:var(--text)}
[data-testid="stCaptionContainer"], [data-testid="stCaptionContainer"] p {color:var(--muted) !important}
[data-testid="stMarkdownContainer"] h2 {font-size:17px !important; margin:14px 0 4px; padding:0; color:var(--h2)}
[data-testid="stMarkdownContainer"] table {width:100%} [data-testid="stMarkdownContainer"] th {background:var(--th)}
[data-testid="stMarkdownContainer"] td, [data-testid="stMarkdownContainer"] th {border-color:var(--border) !important}
.hero {background:linear-gradient(120deg,#0f172a 0%,#312e81 55%,#4f46e5 100%); color:#fff; padding:26px 36px; border-radius:20px;
  display:flex; justify-content:space-between; align-items:center; gap:24px; margin-bottom:14px; box-shadow:0 12px 30px rgba(49,46,129,.28)}
.hero h1 {margin:0; font-size:30px; font-weight:800; letter-spacing:-.5px; color:#fff}
.hero p {margin:6px 0 0; opacity:.85; font-size:15px; color:#fff}
.chips {display:flex; flex-wrap:wrap; gap:8px; margin-top:14px}
.chip {background:rgba(255,255,255,.14); padding:5px 12px; border-radius:999px; font-size:12.5px; font-weight:600; color:#fff}
.provs {display:flex; flex-direction:column; gap:8px; align-items:flex-end; margin-top:34px}
.prov {background:rgba(255,255,255,.16); padding:7px 16px; border-radius:999px; font-size:13px; font-weight:600; white-space:nowrap; color:#fff}
.gdot {display:inline-block; width:8px; height:8px; border-radius:50%; margin-right:8px}
.st-key-themebox {position:fixed; top:16px; right:26px; left:auto !important; width:fit-content !important; max-width:220px; z-index:1000000; background:#312e81; border-radius:999px; padding:2px 14px 2px 6px; box-shadow:0 4px 14px rgba(0,0,0,.3)}
.st-key-themebox p {color:#fff !important; font-weight:600; font-size:13px}
[data-testid="stVerticalBlockBorderWrapper"] {background:var(--card); border:1px solid var(--border) !important; border-radius:16px !important; box-shadow:0 2px 10px rgba(15,23,42,.06)}
.sh {display:flex; gap:12px; align-items:center; margin-bottom:6px}
.num {background:var(--num); color:var(--numfg); font-weight:800; width:34px; height:34px; border-radius:10px; display:flex; align-items:center; justify-content:center}
.sh b {font-size:18px; display:block; color:var(--text)} .sh small {color:var(--muted); font-size:13px}
.pill {color:#fff; font-size:11px; font-weight:700; padding:3px 10px; border-radius:999px; letter-spacing:.4px}
.verdict {display:inline-block; font-weight:700; font-size:13px; padding:5px 14px; border-radius:999px; margin:6px 0 4px}
.kpis {display:grid; grid-template-columns:repeat(3,1fr); gap:12px; margin-bottom:12px}
.kpi {background:var(--sub); border:1px solid var(--border); border-radius:14px; padding:14px 16px}
.kpi small {color:var(--muted); font-weight:600; font-size:12px; text-transform:uppercase; letter-spacing:.5px}
.kpi .v {font-size:30px; font-weight:800; margin-top:2px; color:var(--text)} .kpi .v span {font-size:14px; color:var(--muted); font-weight:600}
.bar {height:7px; background:var(--track); border-radius:9px; overflow:hidden; margin-top:8px} .bar i {display:block; height:100%; border-radius:9px}
.sevs {display:grid; grid-template-columns:repeat(5,1fr); gap:8px; margin:6px 0 12px}
.sev {border:1px solid var(--border); border-radius:12px; padding:10px 4px; text-align:center; background:var(--sub)}
.sev b {display:block; font-size:24px} .sev small {font-size:11px; color:var(--muted); font-weight:700; letter-spacing:.5px}
.fh {display:flex; gap:10px; align-items:center; flex-wrap:wrap; margin-bottom:2px}
.fh b {font-size:16px; color:var(--text)} .fh em {color:var(--muted); font-style:normal; font-size:13px}
.empty {text-align:center; padding:170px 10px; color:var(--muted)} .empty div {font-size:46px} .empty b {color:var(--text)}
textarea, input, [data-baseweb="select"] > div, [data-baseweb="base-input"], [data-testid="stFileUploaderDropzone"] {background:var(--inp) !important; color:var(--text) !important; border-color:var(--border) !important}
[data-baseweb="select"] *, [data-baseweb="popover"] li {color:var(--text)} [data-baseweb="select"] > div > div, [data-baseweb="select"] > div > div > div {background:var(--inp) !important} [data-baseweb="select"] svg {fill:var(--text)}
[data-testid="stFileUploaderDropzone"] * {color:var(--text)} [data-testid="stFileUploaderDropzone"] button {background:var(--card) !important; border:1px solid var(--border) !important; color:var(--text) !important} [data-baseweb="popover"] ul {background:var(--card) !important}
.stButton>button, .stDownloadButton>button {border-radius:10px; font-weight:600; border:1px solid var(--border); background:var(--card); color:var(--text); transition:.15s}
.stButton>button:hover, .stDownloadButton>button:hover {border-color:#6366f1; color:#6366f1; transform:translateY(-1px)}
.stButton>button[kind="primary"] {background:linear-gradient(120deg,#4f46e5,#7c3aed); border:none; color:#fff; padding:.55rem 1.6rem; box-shadow:0 6px 16px rgba(79,70,229,.35)}
.stButton>button[kind="primary"]:hover {color:#fff; filter:brightness(1.08)}
[data-testid="stExpander"] {border-radius:12px !important; border:1px solid var(--border) !important; background:var(--card)}
[data-testid="stCode"], [data-testid="stCode"] pre {background:var(--code) !important}
[data-testid="stChatMessage"] {background:var(--sub); border-radius:12px}
.foot {text-align:center; color:var(--muted); font-size:12px; margin-top:26px}
"""
DARK_EXTRA = """
[data-testid="stCode"] code, [data-testid="stCode"] code span {color:#e5e9f5 !important}
[data-testid="stAlert"] * {color:#1e293b !important}
[data-testid="stSpinner"] * , [data-testid="stStatusWidget"] * {color:var(--text)}
"""
PALETTE = {
    False: dict(bg="#f4f6fb", card="#ffffff", sub="#f8fafc", border="#e5e9f2", text="#0f172a", muted="#64748b", inp="#ffffff",
                track="#e2e8f0", th="#eef2ff", h2="#312e81", num="#eef2ff", numfg="#4f46e5", code="#f8fafc"),
    True: dict(bg="#0a0f1f", card="#151d36", sub="#1c2644", border="#35426d", text="#e5e9f5", muted="#94a3b8", inp="#0f1530",
               track="#2a3558", th="#1e2750", h2="#a5b4fc", num="#232c52", numfg="#a5b4fc", code="#0f1530")}


def build_css(dark):
    root = ":root{" + ";".join(f"--{k}:{v}" for k, v in PALETTE[dark].items()) + "}"
    return f"<style>{root}{CSS_BODY}{DARK_EXTRA if dark else ''}</style>"


def head(n, title, sub):
    st.markdown(f'<div class="sh"><div class="num">{n}</div><div><b>{title}</b><small>{sub}</small></div></div>', unsafe_allow_html=True)


def pill(sev):
    return f'<span class="pill" style="background:{SEV[sev]}">{sev.upper()}</span>'


def tone(score):
    return "#16a34a" if score >= 80 else "#d97706" if score >= 50 else "#dc2626"


def kpi(label, score):
    return (f'<div class="kpi"><small>{label}</small><div class="v">{score}<span> / 100</span></div>'
            f'<div class="bar"><i style="width:{score}%;background:{tone(score)}"></i></div></div>')


state.setdefault("dark", False)
try:
    theme_box = st.container(key="themebox")
except TypeError:  # older Streamlit without container keys
    theme_box = st.container()
with theme_box:
    dark = st.toggle("🌙 Dark mode", key="dark")
charts.set_theme(dark)
SYMBOL = {"groq": "⚡"}
provs = "".join(f'<span class="prov"><i class="gdot" style="background:#22c55e;box-shadow:0 0 0 3px rgba(34,197,94,.35)"></i>{SYMBOL[p]} {llm.NAMES[p]} connected</span>'
                for p in llm.configured() if p == "groq") or \
    '<span class="prov"><i class="gdot" style="background:#fbbf24"></i>○ Groq not connected</span>'
st.markdown(f"""<div id="top"></div>""" + f"""<div class="hero"><div><h1>🛡️ CodeGuard AI</h1>
<p>Multi-agent code review &amp; security analysis for Python and Java</p></div>
<div class="provs">{provs}</div></div>""", unsafe_allow_html=True)
st.markdown(build_css(dark), unsafe_allow_html=True)


@st.cache_resource(show_spinner="Preparing knowledge base...")
def ensure_index():
    if not get_store().count():
        build_index()


try:
    ensure_index()
except Exception as e:
    st.warning(f"Knowledge base not ready ({type(e).__name__}). Check your Gemini key, or set EMBEDDINGS=local in .env to build it without Gemini.")


def clear_result():
    state.pop("review", None)
    state.pop("pdf", None)
    state.chat = []


def load_sample():
    clear_result()
    state.code = (BASE_DIR / "sample_code" / "vulnerable.py").read_text(encoding="utf-8")
    state.filename = "vulnerable.py"
    state.language = "python"


def load_upload():
    up = state.upload
    if not up:
        return
    clear_result()
    sub = process_upload(up.name, up.getvalue())
    state.code, state.filename = sub.code, Path(up.name).name
    if sub.language in ("python", "java"):
        state.language = sub.language


def edited():
    state.filename = "pasted_code"
    clear_result()


left, right = st.columns(2, gap="small")
with left, st.container(border=True):
    head(1, "Submit code", "Paste code or upload a .py / .java file")
    a, b = st.columns([3, 1])
    choice = a.selectbox("Language", ["python", "java"], key="language", label_visibility="collapsed")
    b.button("Load sample", on_click=load_sample)
    st.file_uploader("Upload", type=["py", "java"], key="upload", on_change=load_upload, label_visibility="collapsed")
    st.text_area("Code", key="code", height=395, on_change=edited, placeholder="Paste your code here...", label_visibility="collapsed")
    if st.button("🔍 Analyze", type="primary"):
        clear_result()
        sub = process_submission(state.code, state.filename, choice)
        if sub.valid:
            with st.spinner("Agents reviewing..."):
                result_now = review(sub)
                state.review = (sub, result_now)
                state.pdf = report.build_pdf(sub.filename, sub.language, result_now["findings"], {}, sub.code)
        else:
            for i in sub.issues:
                st.error(f"Line {i.line}: {i.message}" if i.line else i.message)

sub, result = state.get("review", (None, None))
findings = result["findings"] if result else []
PLOT = {"displayModeBar": False}

with right, st.container(border=True):
    head(2, "Overview", "Verdict, health score and severity split")
    if not result:
        st.markdown('<div class="empty"><div>📊</div><b>Your dashboard appears here</b><br>Add code and click Analyze.</div>', unsafe_allow_html=True)
    else:
        bad = any(f.severity in ("Critical", "High") for f in findings)
        text, color = (("Changes requested", "#dc2626") if bad else ("Approved with suggestions", "#d97706") if findings else ("No issues detected", "#16a34a"))
        security = health_score([f for f in findings if f.agent == "Security"])
        quality = health_score([f for f in findings if f.agent != "Security"])
        st.markdown(f'<span class="verdict" style="background:{color}1a;color:{color}">● {text}</span>', unsafe_allow_html=True)
        g1, g2 = st.columns(2)
        g1.plotly_chart(charts.gauge(result["score"]), config=PLOT)
        if findings:
            g2.plotly_chart(charts.donut(findings), config=PLOT)
        else:
            g2.success("No findings to chart.")
        st.markdown('<div class="kpis">' + kpi("Security", security) + kpi("Quality", quality)
                    + f'<div class="kpi"><small>Findings</small><div class="v">{len(findings)}</div><div class="bar"><i style="width:100%;background:#4f46e5"></i></div></div></div>',
                    unsafe_allow_html=True)
        counts = {s: sum(f.severity == s for f in findings) for s in SEV}
        cards = "".join(f'<div class="sev"><b style="color:{SEV[s]}">{n}</b><small>{s.upper()}</small></div>' for s, n in counts.items())
        st.markdown(f'<div class="sevs" style="grid-template-columns:repeat(4,1fr)">{cards}</div>', unsafe_allow_html=True)
        _, pdf_fixes = corrected_file(sub.code, sub.language, findings)
        d = st.columns(4)
        d[0].download_button("⬇ md", result["summary"], "pr_summary.md")
        d[1].download_button("⬇ json", export.to_json(result), "review.json")
        d[2].download_button("⬇ html", export.to_html(result), "review.html")
        d[3].download_button("⬇ PDF report", state.get("pdf") or report.build_pdf(sub.filename, sub.language, findings, pdf_fixes, sub.code), "code_review_report.pdf")

if result:
    st.write("")
    with st.container(border=True):
        head(3, "Findings", "Filter by type, see the fix roadmap or read the analyzed code")
        sec_n = sum(f.agent == "Security" for f in findings)
        t_find, t_road, t_code = st.tabs([f"🛡️ Findings ({len(findings)})", "🗺️ Roadmap", "📄 Code"])
        with t_find:
            labels = {"All": f"All ({len(findings)})", "Security": f"Security ({sec_n})", "Quality": f"Quality ({len(findings) - sec_n})"}
            view = st.radio("Show", list(labels), format_func=labels.get, horizontal=True, key="view")
            shown = [f for f in findings if view == "All" or (f.agent == "Security") == (view == "Security")]
            for f in shown:
                with st.expander(f"{f.id} · {f.severity} · {f.title} · line {f.line}"):
                    st.code(f.snippet, language=sub.language)
                    st.write(f.explanation)
            if not shown:
                st.info("No findings detected in this category.")
        with t_road:
            for title, sev in PHASES:
                items = [f for f in findings if f.severity == sev]
                st.markdown(f'<div class="fh">{pill(sev)}<b>{title}</b><em>{len(items)} item(s) · about {len(items) * EFFORT[sev]} min</em></div>', unsafe_allow_html=True)
                for f in items:
                    st.markdown(f"- **{f.id}** {f.title} (line {f.line}): {f.advice}")
                if not items:
                    st.caption("Nothing in this phase.")
            minutes = sum(EFFORT[f.severity] for f in findings)
            st.info(f"Estimated effort: about {minutes // 60} h {minutes % 60} min (indicative). Projected health score after all fixes: 100/100.")
        with t_code:
            st.code(sub.code, language=sub.language, line_numbers=True, height=320)

    st.write("")
    with st.container(border=True):
        head(4, "PR Summary", "Pull-request review: verdict, blocking issues, suggestions and merge checklist")
        st.markdown(result["summary"].split("\n", 2)[2])

    fixed, fixes = corrected_file(sub.code, sub.language, findings)
    st.write("")
    with st.container(border=True):
        head(5, "Recommendations", "Wrong lines and corrected code, most severe first")
        for n, f in enumerate(findings, 1):
            if f not in shown:
                continue
            with st.container(border=True):
                st.markdown(f'<div class="fh">{pill(f.severity)}<b>#{n} {esc(f.title)}</b><em>{esc(f.category)} · line {f.line} · {f.id}</em></div>', unsafe_allow_html=True)
                st.code(f"{f.line}: {f.snippet}", language=sub.language)
                if f.id in fixes:
                    st.markdown(":green[**✔ Corrected code**]")
                    st.code(fixes[f.id], language=sub.language)
                else:
                    st.markdown(":red[**No safe automatic edit.**] Change this one by hand.")
                    if f.example:
                        st.caption("Example fix")
                        st.code(f.example, language=sub.language)
                st.write(f.explanation)
                if f.references:
                    st.caption("📚 " + "; ".join(f.references))
        if fixes:
            st.markdown("**Corrected file** (automatic edits only; review before using)")
            st.code(fixed, language=sub.language)
            a, b, _ = st.columns([1, 1.3, 4])
            a.download_button("⬇ Download", fixed, "corrected" + (".java" if sub.language == "java" else ".py"))
            if b.button("Verify fix (re-analyze)"):
                check = process_submission(fixed, sub.filename, sub.language)
                if check.valid:
                    st.info(f"{len(findings)} findings before, {len(review(check)['findings'])} after.")
                else:
                    st.error("The corrected file has a syntax error. Fix it by hand.")

st.write("")
with st.container(border=True):
    head(6 if result else 3, "Secure-coding assistant", "Ask about a finding or secure coding. Answers use the knowledge base")
    level = st.selectbox("Explain like", ["Standard", "Beginner"], key="level", help="Standard suits intermediate and expert developers")
    box = st.container()
    with st.form("ask", clear_on_submit=True):
        question = st.text_input("Question", placeholder="e.g. Why is F01 dangerous?", label_visibility="collapsed")
        sent = st.form_submit_button("Ask")
    with box:
        for m in state.chat:
            st.chat_message(m["role"]).markdown(m["content"])
        if sent and question:
            st.chat_message("user").markdown(question)
            with st.chat_message("assistant"):
                with st.spinner("Thinking..."):
                    pieces, sources = answer_stream(question, findings, state.chat, sub.code if sub else "", sub.language if sub else "python", level)
                    text = st.write_stream(pieces)
                if not (text or "").strip():
                    text = "No answer came back from the AI. Check the API key in your .env file."
                    st.markdown(text)
            state.chat += [{"role": "user", "content": question}, {"role": "assistant", "content": text}]
st.markdown('<div class="foot">CodeGuard AI · Multi-agent code review with RAG</div>', unsafe_allow_html=True)
