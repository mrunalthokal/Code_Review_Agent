# CodeGuard AI: Project Report

## Abstract
CodeGuard AI is a multi-agent code review tool for Python and Java. A Code Analysis Agent and a Security Vulnerability Agent run in parallel; a Remediation Agent, a PR Summary Agent and a PDF report module turn the findings into fixes and a review; a RAG assistant answers follow-up questions from a secure coding knowledge base.

## Objectives
Detect OWASP-style vulnerabilities and code smells with severity and line numbers; suggest corrected code; summarize like a pull request; export a report; answer questions grounded in a knowledge base.

## Method by milestone
1. Code submission with syntax validation; knowledge base of 6 documents chunked, embedded and indexed in ChromaDB.
2. Code Analysis and Security agents, parallel orchestration, labelled-sample validation.
3. Remediation, PR summary, findings dashboard, conversational assistant.
4. PDF report, end-to-end testing, optimization, documentation and demonstration.

## Optimizations in Milestone 4
- Severity scoring: repeated findings of one rule cost a third; Java complexity now counts `&&` and `||` like Python (found when a labelled Java sample was under-reported).
- Prompts: remediation asks for two-sentence explanations and minimal fixes in JSON; the assistant must use only the dashboard findings, stay under 150 words and admit gaps; temperature 0.2.
- Retrieval: hybrid re-ranking (vector score plus keyword overlap, duplicate sections removed). On 8 test queries it matched plain vector search (no measurable gain with the local embedder), so it is kept for diversity only.
- Prompt changes could only be checked by reading outputs, not measured, because no Gemini key was available during testing.

## Results
Detection over 7 samples: precision 100%, recall 100%.

| Sample | Findings | Health | Missed | Extra | Fixed file valid | Findings after fix | Fix coverage | PDF | PDF sections |
|---|---|---|---|---|---|---|---|---|---|
| vulnerable.py | 2 | 60 | - | - | True | 0 | 2/2 | True | True |
| Vulnerable.java | 3 | 57 | - | - | True | 3 | 2/3 | True | True |
| smelly.py | 7 | 21 | - | - | True | 6 | 5/7 | True | True |
| Smelly.java | 6 | 40 | - | - | True | 5 | 5/6 | True | True |
| clean.py | 0 | 100 | - | - | True | 0 | 0/0 | True | True |
| complex_app.py | 14 | 0 | - | - | True | 10 | 11/14 | True | True |
| ReportService.java | 10 | 10 | - | - | True | 9 | 6/10 | True | True |

Severity consistency (same rule, different severity): none

| RAG retrieval (hit rate on 8 queries) | |
|---|---|
| vector top-1 | 75% |
| hybrid top-1 | 75% |
| vector top-4 | 100% |
| hybrid top-4 | 100% |

## Limitations
See docs/TECHNICAL_DOCUMENTATION.md section 8. Accuracy figures come from 7 small labelled files written by the project team, so they show the rules work as designed, not real-world accuracy.

## Future work
Multi-line and data-flow analysis, more rules (undefined names, sensitive logging, unclosed resources), a larger independent test set, GitHub pull request integration.
