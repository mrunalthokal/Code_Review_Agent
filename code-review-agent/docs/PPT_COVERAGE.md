# Presentation coverage: what the project implements

Each slide topic of the team presentation, where it is in the project, and where you can show it on the dashboard.

## Conversational assistant (slides: workflow, architecture, features, RAG workflow)
| Slide item | Implemented | Where |
|---|---|---|
| Developer uploads code | Yes | Dashboard, 1 Submit code (paste or upload .py / .java, syntax validation) |
| Code Analysis Agent, Security Agent | Yes | `agents/analysis.py`, `agents/security.py` |
| Developer asks questions about findings | Yes | Dashboard, Secure-coding assistant |
| Natural language conversation | Yes | Chat in the assistant section |
| Context-aware responses | Yes | The assistant receives the findings, the code around them and the chat history |
| Multi-turn conversations | Yes | Last 6 messages are sent; short follow-ups reuse the previous question |
| Secure coding guidance | Yes | Answers use the knowledge base (OWASP, Python, Java, secrets, injection, code smells) |
| Code explanation | Yes | Ask "explain this code" or "explain line 7" (`EXPLAIN` in `agents/assistant.py`) |
| Personalized developer assistance | Yes | "Explain like" selector: Standard (intermediate and expert) or Beginner |
| Question converted to an embedding | Yes | `rag/embeddings.py` (Gemini or local) |
| Similarity search in a vector database | Yes | ChromaDB via `rag/vector_store.py`; keyword fallback if embeddings are unavailable |
| Top-K chunks with metadata (source, title, category) | Yes | `agents/retrieval.py` adds the category; shown in the RAG trace |
| Context sent to the LLM as a structured prompt | Yes | `_prepare()` in `agents/assistant.py` |
| Answer with cited sources | Yes | The prompt asks for [source file]; sources listed under each answer |
| RAG workflow | Yes | Runs behind the assistant; the chat shows only the solution |
| LLM | Yes | Gemini, Groq as automatic backup (`agents/llm.py`) |

## AI agents and orchestrator (slides: agents, how the orchestrator works)
| Slide item | Implemented | Where |
|---|---|---|
| Code Analysis Agent | Yes | `agents/analysis.py` |
| Security Vulnerability Agent | Yes | `agents/security.py` |
| Orchestrator Agent | Yes | `agents/orchestrator.py` |
| Report Generation Agent | Yes | `agents/summary.py` (PR Summary), `agents/report.py` (PDF), `agents/remediation.py` (fixes) |
| 1 Receives the request | Yes | `review()`; recorded in the trace returned by `review()` |
| 2 Selects required agents | Yes | `select_agents()` by language and request |
| 3 Assigns tasks | Yes | Each agent gets the code and language with a task description in the registry |
| 4 Runs agents in parallel (async) | Yes | `asyncio.gather` or a LangGraph graph, whichever is installed |
| 5 Collects outputs | Yes | Waits for all agents, records status, count and time |
| 6 Resolves conflicts with predefined rules | Yes | `resolve()`: Rule 1 merges duplicates, Rule 2 drops a Low quality note on a line with a serious security finding |
| 7 One final report | Yes | Findings, health score, PR Summary, PDF |

## Benefits of multi-agent systems
| Benefit | How it is shown |
|---|---|
| Faster processing / parallel execution | `tests/test_orchestrator.py`: two 0.5 s agents finish in about 0.5 s |
| Better accuracy | Each agent has one focused job and its own rules |
| Fault isolation | If an agent crashes, the others still report; the trace records which failed (tested) |
| Easy expansion | Add one entry to `AGENTS` in `agents/orchestrator.py` and it is selected, run, merged and reported |
| Reusable agents | Agents are plain functions `agent(code, language)`, reused by the tests, the report and Verify fix |

## Technologies
| Slide item | In the project |
|---|---|
| Python async programming | Used: `asyncio` runs the agents in parallel |
| LangGraph | Used: the agent graph (agents start together, join at a collect step); set `ORCHESTRATOR=asyncio` to disable |
| LangChain | Installed automatically as a LangGraph dependency; the project does not call it directly |
| CrewAI, AutoGen, OpenAI Agents SDK | Not used. They are alternatives that solve the same orchestration job; using them together with LangGraph would duplicate the orchestrator. Describe them on the slide as frameworks considered |

Run `python -m tests.test_orchestrator` to demonstrate parallel run, fault isolation and conflict rules.
