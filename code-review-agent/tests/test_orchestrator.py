"""Orchestrator checks. Run: python -m tests.test_orchestrator"""
import time
from unittest.mock import patch

from agents import orchestrator as O
from agents.models import Finding

CODE = open("sample_code/vulnerable.py", encoding="utf-8").read()


def f(agent, rule, sev, line):
    return Finding(agent, rule, "t", sev, line, "c", "a")


def main():
    for engine in ("asyncio", "langgraph"):
        with patch.object(O, "ORCHESTRATOR", engine):
            findings, trace = O.run_agents(CODE, "python")
            assert {x.rule for x in findings} == {"SEC01", "SEC02"}, engine
            assert trace["selected"] == list(O.AGENTS), engine
            print(engine, "->", trace["engine"], [(r["agent"], r["count"]) for r in trace["results"]])

    def slow(code, language):
        time.sleep(0.5)
        return []
    reg = {n: (slow, v[1], v[2]) for n, v in O.AGENTS.items()}
    with patch.dict(O.AGENTS, reg):
        t = time.time(); O.run_agents(CODE, "python"); took = time.time() - t
    assert took < 0.9, "agents did not run in parallel"
    print("parallel: 2 agents x 0.5s took %.2fs" % took)

    def boom(code, language):
        raise RuntimeError("crash")
    with patch.dict(O.AGENTS, {"Security Vulnerability Agent": (boom, {"python", "java"}, "x"), "Code Analysis Agent": O.AGENTS["Code Analysis Agent"]}):
        _, trace = O.run_agents("def f(a,b,c,d,e,f,g):\n    pass\n", "python")
    assert [r["status"] for r in trace["results"]] == ["ok", "failed"] and trace["results"][0]["count"] == 1
    print("fault isolation: one agent failed, the other still reported", trace["results"][0]["count"], "finding")

    kept, log = O.resolve([f("Security", "SEC02", "High", 5), f("Code Analysis", "QLT08", "Low", 5), f("Code Analysis", "QLT05", "Medium", 5),
                           f("Security", "SEC02", "High", 5)])
    assert [x.rule for x in kept] == ["SEC02", "QLT05"] and len(log) == 2
    print("conflict rules:", log)


if __name__ == "__main__":
    main()
