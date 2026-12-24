"""LLM-backed Sigma rule generator for SigmaForge (Lot B)."""
from __future__ import annotations

import re
from typing import Any

from contract.models import RetrievedRule, Scenario, ValidationIssue
from llm import ollama_client
from prompts.sigma_v1 import PROMPT_VERSION, build_prompt

_YAML_FENCE_RE = re.compile(r"```(?:yaml|yml)?\s*\n(?P<body>.*?)```", re.DOTALL | re.IGNORECASE)
_SIGMA_KEYS = ("title:", "logsource:", "detection:")


def extract_yaml(raw: str) -> str:
    """Extract a Sigma YAML rule from an LLM response.

    Removes Markdown fences and surrounding prose. Raises ValueError when no
    plausible Sigma YAML rule is found.
    """
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("LLM response is empty; no YAML rule found")

    candidates: list[str] = []
    for match in _YAML_FENCE_RE.finditer(raw):
        body = match.group("body").strip()
        if body:
            candidates.append(body)
    if not candidates:
        candidates.append(raw.strip())

    for candidate in candidates:
        cleaned = _strip_prose(candidate).strip()
        cleaned = _normalize_yaml_shape(cleaned)
        if _looks_like_sigma_yaml(cleaned):
            return cleaned

    raise ValueError("LLM response does not contain an extractable Sigma YAML rule")


def _strip_prose(text: str) -> str:
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    # Drop common preambles before YAML starts.
    start = 0
    for idx, line in enumerate(lines):
        stripped = line.strip()
        if not stripped:
            continue
        low = stripped.lower()
        if low.startswith(("here is", "here's", "sure", "voici", "below is")):
            continue
        normalized = stripped[2:].strip() if stripped.startswith("- ") else stripped
        if normalized.lower().startswith(("title:", "logsource:", "id:", "status:", "description:", "detection:", "tags:")):
            start = idx
            break
        # keep scanning; YAML may start later
    else:
        start = 0
    cleaned = "\n".join(lines[start:]).strip()
    if not cleaned:
        return cleaned

    block = cleaned.split("\n")
    # Trim trailing prose: walk backwards past obvious sentence-like lines.
    end = len(block)
    while end > 0 and not block[end - 1].strip():
        end -= 1
    while end > 0:
        line = block[end - 1].strip()
        if not line:
            end -= 1
            continue
        # YAML-like lines: key/value, list item, comment, block scalar markers.
        if line.startswith(("-", "#", "|", ">", "{", "[")) or re.match(r"^[A-Za-z0-9_.|\\-]+\s*:", line):
            break
        # Looks like prose/sentence.
        if len(line.split()) >= 3:
            end -= 1
            continue
        break
    return "\n".join(block[:end]).strip()


_DOUBLE_QUOTED_RE = re.compile(r'"(?:[^"\\]|\\.)*"')
_PERCENT_SCALAR_RE = re.compile(r"^(\s*(?:-\s+)?[^:#\n]+:\s+)(%[^\n]*)$", re.MULTILINE)
_YAML_SIMPLE_ESCAPES = set('0abtnvfre "/\\N_LP')
_HEX_DIGITS = set("0123456789abcdefABCDEF")


def _quote_percent_scalars(text: str) -> str:
    """Quote plain scalar values starting with '%' (invalid YAML directive otherwise)."""
    return _PERCENT_SCALAR_RE.sub(lambda m: f"{m.group(1)}'{m.group(2).strip()}'", text)


def _valid_yaml_escape(body: str, pos: int) -> bool:
    """Return True when body[pos] starts a valid single-character YAML escape."""
    if pos >= len(body):
        return False
    ch = body[pos]
    if ch in _YAML_SIMPLE_ESCAPES:
        return True
    width = {"x": 2, "u": 4, "U": 8}.get(ch)
    if width is None or pos + width >= len(body):
        return False
    return all(c in _HEX_DIGITS for c in body[pos + 1:pos + 1 + width])


def _repair_double_quoted_escapes(text: str) -> str:
    """Double invalid backslash escapes inside double-quoted YAML scalars."""
    def fix(match: re.Match[str]) -> str:
        body = match.group(0)[1:-1]
        out: list[str] = []
        i = 0
        while i < len(body):
            ch = body[i]
            if ch == "\\" and i + 1 < len(body):
                nxt = body[i + 1]
                if _valid_yaml_escape(body, i + 1):
                    out.append(ch)
                    out.append(nxt)
                else:
                    out.append("\\\\")
                    out.append(nxt)
                i += 2
            else:
                out.append(ch)
                i += 1
        return '"' + "".join(out) + '"'
    return _DOUBLE_QUOTED_RE.sub(fix, text)


def _drop_string_modifiers_on_numbers(node: Any) -> Any:
    """Remove Sigma modifiers attached to numeric values (e.g. EventID|contains: 4720)."""
    if isinstance(node, dict):
        fixed: dict[Any, Any] = {}
        for key, value in node.items():
            new_key = key
            if (
                isinstance(key, str)
                and "|" in key
                and isinstance(value, int)
                and not isinstance(value, bool)
            ):
                field = key.partition("|")[0]
                if field not in fixed:
                    new_key = field
            fixed[new_key] = _drop_string_modifiers_on_numbers(value)
        return fixed
    if isinstance(node, list):
        return [_drop_string_modifiers_on_numbers(item) for item in node]
    return node


def _normalize_yaml_shape(text: str) -> str:
    """Fix common LLM YAML shape issues (e.g. top-level list item)."""
    if not text:
        return text
    lines = text.split("\n")
    # Case: model returned a single list item like "- title: ..." followed by top-level keys.
    if lines[0].lstrip().startswith("- "):
        m = re.match(r"^(\s*)-\s+(title\s*:.*)$", lines[0], flags=re.IGNORECASE)
        if m:
            indent = m.group(1)
            lines[0] = indent + m.group(2)
            # also de-indent following lines if they were indented under the list item
            if len(lines) > 1 and all((not ln.strip()) or ln.startswith(indent + "  ") for ln in lines[1:] if ln.strip()):
                lines = [lines[0]] + [ln[2:] if ln.startswith(indent + "  ") else ln for ln in lines[1:]]
            return "\n".join(lines).strip()
    # Case: YAML list containing one mapping
    try:
        import yaml  # local import to keep module light
    except Exception:
        return text
    prepared = _quote_percent_scalars(text)
    try:
        data = yaml.safe_load(prepared)
    except Exception:
        try:
            data = yaml.safe_load(_repair_double_quoted_escapes(prepared))
        except Exception:
            return text
    if isinstance(data, list) and len(data) == 1 and isinstance(data[0], dict):
        cleaned = _drop_string_modifiers_on_numbers(data[0])
        return yaml.safe_dump(cleaned, sort_keys=False, allow_unicode=True).strip()
    if isinstance(data, dict):
        cleaned = _drop_string_modifiers_on_numbers(data)
        return yaml.safe_dump(cleaned, sort_keys=False, allow_unicode=True).strip()
    return text


def _looks_like_sigma_yaml(text: str) -> bool:
    lower = text.lower()
    return all(key in lower for key in _SIGMA_KEYS)


class LlmGenerator:
    """Generate Sigma YAML using a local Ollama model."""

    name = "llm"

    def __init__(self, client: Any = ollama_client, temperature: float = 0):
        self.client = client
        self.temperature = temperature
        self.last_raw: str | None = None
        self.last_prompt: str | None = None
        self.prompt_version = PROMPT_VERSION

    def generate(self, scenario: Scenario, retrieved: list[RetrievedRule], issues: list[ValidationIssue]) -> str:
        prompt = build_prompt(scenario, retrieved, issues)
        self.last_prompt = prompt
        raw = self.client.generate(prompt, schema=None, temperature=self.temperature)
        self.last_raw = raw
        return extract_yaml(raw)
