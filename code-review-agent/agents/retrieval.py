"""Hybrid retrieval: over-fetch by vector similarity, drop duplicate sections, re-rank with keyword overlap."""
import re
from concurrent.futures import ThreadPoolExecutor

from agents import llm
from rag.pipeline import get_store

SEARCH_TIMEOUT = 4  # seconds to wait for the embedding service before using local keyword search
_DOCS = []
CATEGORY = {"owasp_top10.md": "OWASP Top 10", "injection_xss_csrf.md": "Injection / XSS / CSRF", "secrets_auth.md": "Secrets & Authentication",
            "python_secure_coding.md": "Python secure coding", "java_secure_coding.md": "Java secure coding", "code_smells_best_practices.md": "Code quality"}


def _tag(hit, mode):
    return dict(hit, category=CATEGORY.get(hit["source"], "Security guidance"), mode=mode)

STOP = {"the", "and", "for", "how", "what", "why", "with", "that", "this", "are", "can", "does", "should", "use", "from", "your", "code"}


def _terms(text):
    return set(re.findall(r"[a-z0-9]{3,}", text.lower())) - STOP


def lexical(query, k=4):
    """Keyword search over the indexed chunks. Needs no embedding call, so it is instant and never hangs."""
    if not _DOCS:
        got = get_store().col.get(include=["documents", "metadatas"])
        _DOCS.extend((m["source"], m["section"], d) for d, m in zip(got["documents"], got["metadatas"]))
    q = _terms(query)
    scored = [(len(q & _terms(sec)) * 2 + len(q & _terms(text)), src, sec, text) for src, sec, text in _DOCS]
    top = sorted(scored, key=lambda x: -x[0])[:k]
    return [_tag({"source": s, "section": sec, "text": t, "score": round(sc / max(len(q) * 3, 1), 3)}, "keyword") for sc, s, sec, t in top if sc > 0]


def _search(query, n):
    pool = ThreadPoolExecutor(max_workers=1)
    job = pool.submit(lambda: get_store().search(query, n))
    try:
        return job.result(timeout=SEARCH_TIMEOUT)
    finally:
        pool.shutdown(wait=False)  # do not wait for a slow call


def retrieve(query, k=4, vector_only=False):
    if not llm.embeddings_ready():  # quota reached: skip the embedding call
        return lexical(query, k)
    try:
        hits = _search(query, k if vector_only else k * 3)
    except Exception as e:
        llm.note_error("gemini", e)
        return lexical(query, k)
    hits = [_tag(h, "vector") for h in hits]
    if vector_only:
        return hits
    q, seen, ranked = _terms(query), set(), []
    for h in hits:
        key = (h["source"], h["section"])
        if key in seen:
            continue
        seen.add(key)
        overlap = len(q & _terms(h["text"])) / max(len(q), 1)
        title = len(q & _terms(h["section"])) / max(len(q), 1)
        ranked.append(dict(h, score=round(0.6 * h["score"] + 0.3 * overlap + 0.1 * title, 3)))
    return sorted(ranked, key=lambda h: -h["score"])[:k]
