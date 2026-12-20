# CodeGuard AI: Technical Documentation

## 1. Purpose
Reviews submitted Python and Java code for security vulnerabilities (OWASP-style) and code quality problems, suggests fixes, and answers follow-up questions from a secure coding knowledge base (RAG).

## 2. Setup
```
python -m pip install -r requirements.txt
copy .env.example .env        (add GEMINI_API_KEY; optional GEMINI_MODEL)
python -m streamlit run app.py
```
Without a key the app runs offline: rule-based detection, local embeddings, retrieval-only assistant.

## 3. Architecture and flow
Submission (validate) -> Code Analysis Agent + Security Vulnerability Agent (parallel) -> merge, dedupe, sort -> Remediation Agent -> PR Summary Agent -> dashboard, PDF report, RAG assistant.

| Module | File | Responsibility |
|---|---|---|
| Code submission | modules/code_submission.py | Paste/upload, language check, syntax validation |
| Knowledge base | rag/, knowledge_base/ | Chunk, embed, index OWASP and secure coding documents (ChromaDB) |
| Code Analysis Agent | agents/analysis.py | Complexity, long functions, many parameters, god class, bare/empty except, mutable defaults, wildcard imports, string `==` (Java) |
| Security Agent | agents/security.py | 10 pattern rules: injection, secrets, deserialization, weak crypto, TLS, debug, CSRF, XSS |
| Orchestrator | agents/orchestrator.py | Selects agents from a registry, assigns tasks, runs them in parallel (asyncio or LangGraph) with per-agent fault isolation, resolves conflicts by rules, numbers findings F01.., builds the final report and a trace (engine, per-agent timing, conflict log) returned by review() |
| Remediation Agent | agents/remediation.py, fixer.py | Explanation, example fix, safe one-line auto-fixes, KB references |
| PR Summary Agent | agents/summary.py | Verdict, severity table, prioritized fix list |
| Report module | agents/report.py | Detailed PDF: cover with scores, executive summary, methodology, code metrics, severity and category breakdown, quality assessment, security risk analysis (CWE, impact, example attack), remediation roadmap with effort, per-finding code excerpts, fix verification, appendix |
| Retrieval | agents/retrieval.py | Over-fetch, drop duplicate sections, keyword re-rank |
| Assistant | agents/assistant.py | Lists findings directly; otherwise retrieval + Gemini answer |

## 4. Data model
`Finding`: agent, rule, title, severity (Critical/High/Medium/Low), line, category, advice, example, snippet, id, explanation, references.

## 5. Scoring
Penalty per finding: Critical 25, High 15, Medium 7, Low 3. Score = 100 minus penalties, minimum 0. A repeat of the same rule costs one third. Security and Quality scores use the same formula on their own findings. Bands: 90+ Excellent, 75+ Good, 50+ Fair, below 50 Poor.

## 6. AI providers and privacy
AI calls go through agents/llm.py: Gemini first, Groq as an automatic backup when Gemini hits its quota (set GROQ_API_KEY; LLM_PROVIDER=auto|gemini|groq; EMBEDDINGS=local keeps knowledge-base search off Gemini). With a key, flagged lines, questions and finding details are sent to Gemini (explanations, fixes, chat answers, embeddings). Detection never depends on Gemini. Secrets in flagged lines are masked before use.

## 7. Testing
`python -m tests.test_detection` (labelled accuracy) and `python -m tests.test_e2e` (detection, remediation validity, report completeness, severity consistency, retrieval). Results: docs/TEST_RESULTS.md.

## 8. Known limitations
Line-based rules miss multi-line SQL and data flow; no checks for undefined variables, logged secrets or unclosed connections; auto-fix covers simple one-line cases only; test samples are small and written by the project team.

## 9. Presentation coverage
See docs/PPT_COVERAGE.md for each slide topic mapped to the code and the dashboard.
