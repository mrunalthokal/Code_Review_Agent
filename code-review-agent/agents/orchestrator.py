"""Orchestrator Agent: receives the request, selects agents, assigns tasks, runs them in parallel,
collects outputs, resolves conflicts and builds the final report."""
import asyncio
import operator
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Annotated, TypedDict

from agents import analysis, remediation, security, summary
from agents.models import SEVERITY, health_score
from config import ORCHESTRATOR

# Agent registry: add a new agent here (name -> function, languages, task) and it is selected, run and merged automatically.
AGENTS = {
    "Code Analysis Agent": (analysis.analyze, {"python", "java"}, "Check syntax-level quality: complexity, long methods, many parameters, god classes, bad practices"),
    "Security Vulnerability Agent": (security.scan, {"python", "java"}, "Scan for OWASP-style vulnerabilities: injection, secrets, weak crypto, unsafe deserialization, XSS"),
}


def select_agents(language, request=None):
    return [n for n, (_, langs, _) in AGENTS.items() if language in langs and (request is None or n in request)]


def _run_agent(name, code, language):
    start = time.perf_counter()
    try:
        found, status, error = AGENTS[name][0](code, language), "ok", ""
    except Exception as e:  # fault isolation: one failing agent never stops the others
        found, status, error = [], "failed", f"{type(e).__name__}: {e}"[:120]
    return {"agent": name, "status": status, "findings": found, "ms": round((time.perf_counter() - start) * 1000), "error": error}


def _run_asyncio(selected, code, language):
    async def main():
        return await asyncio.gather(*(asyncio.to_thread(_run_agent, n, code, language) for n in selected))
    with ThreadPoolExecutor(max_workers=1) as pool:  # own thread, so it works even if a loop is already running
        return list(pool.submit(asyncio.run, main()).result())


def _run_langgraph(selected, code, language):
    from langgraph.graph import END, START, StateGraph

    class State(TypedDict):
        code: str
        language: str
        results: Annotated[list, operator.add]

    graph = StateGraph(State)
    graph.add_node("collect", lambda state: {})
    for name in selected:  # one node per agent; all start together and join at "collect"
        key = name.replace(" ", "_")
        graph.add_node(key, lambda state, n=name: {"results": [_run_agent(n, state["code"], state["language"])]})
        graph.add_edge(START, key)
        graph.add_edge(key, "collect")
    graph.add_edge("collect", END)
    results = graph.compile().invoke({"code": code, "language": language, "results": []})["results"]
    return sorted(results, key=lambda r: list(AGENTS).index(r["agent"]))


def _engine():
    if ORCHESTRATOR == "asyncio":
        return "asyncio", _run_asyncio
    try:
        import langgraph  # noqa: F401
        return "LangGraph", _run_langgraph
    except ImportError:
        return "asyncio", _run_asyncio


def resolve(findings):
    """Predefined conflict rules. Returns (kept findings, log of decisions)."""
    log, unique = [], {}
    for f in findings:  # rule 1: the same finding reported twice is merged
        key = (f.rule, f.line, f.title)
        if key in unique:
            log.append(f"Rule 1: duplicate {f.rule} on line {f.line} merged")
        else:
            unique[key] = f
    secure_lines = {f.line for f in unique.values() if f.agent == "Security" and f.severity in ("Critical", "High")}
    kept = []
    for f in unique.values():  # rule 2: on a line with a serious security finding, a Low quality note is dropped
        if f.agent != "Security" and f.severity == "Low" and f.line in secure_lines:
            log.append(f"Rule 2: Low {f.rule} on line {f.line} dropped, the Security finding on that line takes precedence")
        else:
            kept.append(f)
    return kept, log


def run_agents(code, language, request=None):
    start = time.perf_counter()
    selected = select_agents(language, request)
    engine, runner = _engine()
    results = runner(selected, code, language)
    merged, log = resolve([f for r in results for f in r["findings"]])
    ordered = sorted(merged, key=lambda f: (-SEVERITY[f.severity], f.line))
    lines = code.splitlines()
    for i, f in enumerate(ordered, 1):
        f.id = f"F{i:02d}"
        f.snippet = lines[f.line - 1].strip() if 0 < f.line <= len(lines) else ""
        if f.rule == "SEC02":  # never echo secrets into reports or prompts
            f.snippet = f.snippet.split("=")[0] + "= '***'"
    trace = {"engine": engine, "language": language, "lines": len(lines), "selected": selected,
             "tasks": {n: AGENTS[n][2] for n in selected},
             "results": [{k: r[k] for k in ("agent", "status", "ms", "error")} | {"count": len(r["findings"])} for r in results],
             "conflicts": log, "detect_ms": round((time.perf_counter() - start) * 1000)}
    return ordered, trace


def detect(code, language):
    return run_agents(code, language)[0]


def review(submission):
    findings, trace = run_agents(submission.code, submission.language)
    start = time.perf_counter()
    remediation.remediate(findings, submission.language)
    score = health_score(findings)
    report = summary.pr_summary(submission.filename, findings, score)
    trace["report_ms"] = round((time.perf_counter() - start) * 1000)
    trace["filename"] = submission.filename
    return {"findings": findings, "score": score, "summary": report, "trace": trace}
