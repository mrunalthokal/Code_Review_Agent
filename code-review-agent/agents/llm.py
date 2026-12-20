"""LLM calls with automatic provider fallback: Gemini first, Groq as a free backup (or either one alone)."""
import json
import logging
import time

import requests

from config import GEMINI_API_KEY, GROQ_API_KEY, GROQ_MODEL, LLM_MODEL, LLM_PROVIDER

LAST_ERROR = ""
QUOTA_MESSAGE = "AI quota reached (429): wait a minute or add a second provider key (GROQ_API_KEY). Built-in answers are used meanwhile"
GROQ_URL = "https://api.groq.com/openai/v1/chat/completions"
_COOLDOWN = {"gemini": 0.0, "groq": 0.0}
_KEYS = {"gemini": GEMINI_API_KEY, "groq": GROQ_API_KEY}
NAMES = {"gemini": "Gemini", "groq": "Groq"}


def configured():
    """Providers that have a key, in the order they are tried."""
    order = ("gemini", "groq") if LLM_PROVIDER in ("", "auto") else (LLM_PROVIDER,)
    return [p for p in order if _KEYS.get(p)]


def label():
    names = [NAMES[p] for p in configured()]
    return " + ".join(names) + (" (backup)" if len(names) > 1 else "") if names else ""


def embeddings_ready():
    """False while Gemini is over quota, so searches skip the embedding call."""
    return not GEMINI_API_KEY or time.time() >= _COOLDOWN["gemini"]


def note_error(provider, e):
    """Record an error; after a quota error stop calling that provider for a minute."""
    global LAST_ERROR
    text = str(e)
    for key in _KEYS.values():
        if key:
            text = text.replace(key, "***")
    if "429" in text or "RESOURCE_EXHAUSTED" in text or "rate limit" in text.lower():
        _COOLDOWN[provider] = time.time() + 60
        LAST_ERROR = f"{NAMES[provider]} quota reached (429)"
    else:
        LAST_ERROR = f"{NAMES[provider]}: {text[:140]}"
    logging.warning("LLM call failed: %s", LAST_ERROR)


def _config(temperature, max_tokens):
    return {"temperature": temperature, **({"max_output_tokens": max_tokens} if max_tokens else {})}


def _gemini_client(timeout):
    from google import genai
    return genai.Client(api_key=GEMINI_API_KEY, http_options={"timeout": timeout * 1000})


def _gemini_ask(prompt, temperature, timeout, max_tokens):
    return _gemini_client(timeout).models.generate_content(model=LLM_MODEL, contents=prompt, config=_config(temperature, max_tokens)).text


def _gemini_stream(prompt, temperature, timeout, max_tokens):
    for chunk in _gemini_client(timeout).models.generate_content_stream(model=LLM_MODEL, contents=prompt, config=_config(temperature, max_tokens)):
        if chunk.text:
            yield chunk.text


_GROQ_MODEL = [GROQ_MODEL]  # replaced automatically if the configured model is not available to this key
_SKIP = ("whisper", "guard", "tts", "embed", "prompt", "safeguard", "orpheus", "playai")


def _groq_pick_model(timeout):
    """Ask Groq which models this key can use and choose a chat model."""
    r = requests.get(GROQ_URL.replace("/chat/completions", "/models"), headers={"Authorization": f"Bearer {GROQ_API_KEY}"}, timeout=timeout)
    ids = [m["id"] for m in r.json().get("data", []) if not any(s in m["id"] for s in _SKIP)]
    for wanted in ("llama-3.3-70b", "llama-3.1-8b-instant", "llama", "gpt-oss", "qwen"):
        for i in ids:
            if wanted in i:
                return i
    return ids[0] if ids else None


def _groq_request(prompt, temperature, timeout, max_tokens, stream, retried=False):
    body = {"model": _GROQ_MODEL[0], "messages": [{"role": "user", "content": prompt}], "temperature": temperature, "stream": stream}
    if max_tokens:
        body["max_tokens"] = max_tokens
    r = requests.post(GROQ_URL, headers={"Authorization": f"Bearer {GROQ_API_KEY}"}, json=body, timeout=timeout, stream=stream)
    if r.status_code == 404 and not retried:  # configured model not available: pick one this key can use
        model = _groq_pick_model(timeout)
        if model and model != _GROQ_MODEL[0]:
            logging.warning("Groq model %s unavailable, using %s", _GROQ_MODEL[0], model)
            _GROQ_MODEL[0] = model
            return _groq_request(prompt, temperature, timeout, max_tokens, stream, True)
    if r.status_code != 200:
        raise RuntimeError(f"{r.status_code} {r.text[:120]}")
    return r


def _groq_ask(prompt, temperature, timeout, max_tokens):
    return _groq_request(prompt, temperature, timeout, max_tokens, False).json()["choices"][0]["message"]["content"]


def _groq_stream(prompt, temperature, timeout, max_tokens):
    with _groq_request(prompt, temperature, timeout, max_tokens, True) as r:
        for line in r.iter_lines(decode_unicode=True):
            if not line or not line.startswith("data:"):
                continue
            data = line[5:].strip()
            if data == "[DONE]":
                break
            piece = json.loads(data)["choices"][0]["delta"].get("content")
            if piece:
                yield piece


_ASK = {"gemini": _gemini_ask, "groq": _groq_ask}
_STREAM = {"gemini": _gemini_stream, "groq": _groq_stream}


def _usable():
    global LAST_ERROR
    LAST_ERROR = "" if configured() else "no API key found in .env"
    ready = [p for p in configured() if time.time() >= _COOLDOWN[p]]
    if configured() and not ready:
        LAST_ERROR = QUOTA_MESSAGE
    return ready


def ask(prompt, temperature=0.2, timeout=60, max_tokens=None):
    """Returns the model text, or None (reason in LAST_ERROR) so callers can fall back."""
    for p in _usable():
        try:
            text = _ASK[p](prompt, temperature, timeout, max_tokens)
            if (text or "").strip():
                return text
            note_error(p, "empty answer")
        except Exception as e:
            note_error(p, e)
    return None


def stream(prompt, temperature=0.2, timeout=60, max_tokens=None):
    """Yields the answer piece by piece; tries the next provider if one fails before answering."""
    for p in _usable():
        got = False
        try:
            for piece in _STREAM[p](prompt, temperature, timeout, max_tokens):
                got = True
                yield piece
            if got:
                return
            note_error(p, "empty answer")
        except Exception as e:
            note_error(p, e)
            if got:
                return


def check_key():
    """One real call per configured provider, so a wrong key, model or quota problem shows clearly."""
    if not configured():
        return False, "No key found in .env. Add GEMINI_API_KEY or GROQ_API_KEY."
    lines, ok = [], False
    for p in configured():
        try:
            _ASK[p]("Reply OK", 0, 20, 5)
            _COOLDOWN[p] = 0.0
            ok = True
            lines.append(f"{NAMES[p]} works ({LLM_MODEL if p == 'gemini' else _GROQ_MODEL[0]}).")
        except Exception as e:
            text = str(e)
            for key in _KEYS.values():
                text = text.replace(key, "***") if key else text
            quota = "429" in text or "RESOURCE_EXHAUSTED" in text
            lines.append(f"{NAMES[p]}: " + ("quota exceeded (429), wait for the limit to reset, use a key from another project, or use the other provider." if quota else text[:200]))
    return ok, "  \n".join(lines)
