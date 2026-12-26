"""Ollama local client for SigmaForge (Lot B)."""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from typing import Any


class OllamaError(RuntimeError):
    """Base error for local Ollama failures."""


class OllamaConnectionError(OllamaError):
    """Raised when the local Ollama server cannot be reached."""


class OllamaModelError(OllamaError):
    """Raised when the requested model is unavailable."""


class OllamaTimeoutError(OllamaError):
    """Raised when Ollama does not answer within the configured timeout."""


class OllamaResponseError(OllamaError):
    """Raised when Ollama returns an empty or malformed response."""


def _base_url() -> str:
    return os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434").rstrip("/")


def _model() -> str:
    return os.environ.get("SIGMAFORGE_OLLAMA_MODEL", "qwen2.5-coder:3b")


def _opener() -> urllib.request.OpenerDirector:
    # Bypass system proxies for local/LAN Ollama endpoints to avoid corporate/proxy 502s.
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _post_json(path: str, payload: dict[str, Any], timeout: float) -> dict[str, Any]:
    url = f"{_base_url()}{path}"
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with _opener().open(req, timeout=timeout) as resp:
            raw = resp.read()
    except TimeoutError as exc:
        raise OllamaTimeoutError(f"Ollama timeout after {timeout}s at {url}") from exc
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        if exc.code == 404:
            raise OllamaModelError(
                f"Ollama model not found at {url}. Check `ollama list` and SIGMAFORGE_OLLAMA_MODEL. "
                f"Details: {body.strip()}"
            ) from exc
        raise OllamaError(f"Ollama HTTP {exc.code} at {url}: {body.strip()}") from exc
    except urllib.error.URLError as exc:
        raise OllamaConnectionError(
            f"Cannot reach local Ollama at {url}. Is `ollama serve` running? Details: {exc.reason}"
        ) from exc

    try:
        return json.loads(raw.decode("utf-8"))
    except json.JSONDecodeError as exc:
        raise OllamaResponseError(f"Ollama returned invalid JSON: {exc}") from exc


def check_connection(timeout: float = 5.0) -> dict[str, Any]:
    """Return Ollama tags payload or raise a clear local error."""
    url = f"{_base_url()}/api/tags"
    req = urllib.request.Request(url, method="GET")
    try:
        with _opener().open(req, timeout=timeout) as resp:
            raw = resp.read()
    except TimeoutError as exc:
        raise OllamaTimeoutError(f"Ollama timeout after {timeout}s at {url}") from exc
    except urllib.error.URLError as exc:
        raise OllamaConnectionError(
            f"Cannot reach local Ollama at {url}. Is `ollama serve` running? Details: {exc.reason}"
        ) from exc
    try:
        return json.loads(raw.decode("utf-8"))
    except json.JSONDecodeError as exc:
        raise OllamaResponseError(f"Ollama returned invalid JSON from /api/tags: {exc}") from exc


def processor_label(timeout: float = 3.0) -> str:
    """Processeur reellement utilise par le modele charge, lu dans /api/ps."""
    try:
        with _opener().open(f"{_base_url()}/api/ps", timeout=timeout) as resp:
            loaded = json.loads(resp.read().decode("utf-8")).get("models") or []
    except (OSError, ValueError):
        return "processeur inconnu"
    entry = next((m for m in loaded if _model() in (m.get("name"), m.get("model"))), None)
    if entry is None or not entry.get("size"):
        return "modèle pas encore chargé"
    share = round(100 * (entry.get("size_vram") or 0) / entry["size"])
    if share >= 100:
        return "100 % GPU"
    return f"{share} % GPU, {100 - share} % CPU" if share else "CPU"


def generate(prompt: str, schema: dict | str | None = None, temperature: float = 0) -> str:
    """Generate text from a local Ollama model.

    When schema is provided it is sent as Ollama's structured-output ``format``
    (JSON schema), which constrains the response to a valid JSON object. The
    default temperature is 0 for reproducible runs.
    """
    if not isinstance(prompt, str) or not prompt.strip():
        raise ValueError("prompt must be a non-empty string")

    timeout = float(os.environ.get("SIGMAFORGE_OLLAMA_TIMEOUT", "600"))
    # Une regle Sigma fait environ 250 tokens : sans plafond, un petit modele peut boucler
    # sans fin (ex. en recopiant une commande base64).
    max_tokens = int(os.environ.get("SIGMAFORGE_OLLAMA_NUM_PREDICT", "640"))
    payload: dict[str, Any] = {
        "model": _model(),
        "prompt": prompt,
        "stream": False,
        # garde le modele en memoire entre deux generations (defaut Ollama : 5 min)
        "keep_alive": os.environ.get("SIGMAFORGE_OLLAMA_KEEP_ALIVE", "60m"),
        "options": {
            "temperature": temperature,
            "num_predict": max_tokens,
            "num_thread": int(os.environ.get("SIGMAFORGE_OLLAMA_NUM_THREADS", "4")),
        },
    }
    # Keep schema accepted but do not depend on it; callers may pass JSON schema.
    if schema is not None:
        payload["format"] = schema

    # 2e essai seulement si le 1er a boucle : memes consignes, repetition penalisee.
    attempts: tuple[dict[str, Any], ...] = ({}, {"repeat_penalty": 1.2, "repeat_last_n": 256})
    max_attempts = int(os.environ.get("SIGMAFORGE_OLLAMA_MAX_ATTEMPTS", "2"))
    attempts = attempts[:max(1, min(len(attempts), max_attempts))]
    for extra in attempts:
        body = {**payload, "options": {**payload["options"], **extra}}
        data = _post_json("/api/generate", body, timeout=timeout)
        response = data.get("response")
        if not isinstance(response, str) or not response.strip():
            raise OllamaResponseError("Ollama returned an empty response")
        if data.get("done_reason") != "length":
            return response
    raise OllamaResponseError(
        f"Le modèle se répète sans finir la règle (arrêté à {data.get('eval_count', max_tokens)} "
        f"tokens, {len(attempts)} essais). Fin reçue : …{response[-120:]!r}"
    )
