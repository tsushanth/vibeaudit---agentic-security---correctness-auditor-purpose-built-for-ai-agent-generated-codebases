"""Intent-violation check: asks Claude whether a diff's logic contradicts
the intent stated in its own commit message. This is the one check that
needs an LLM call rather than a pattern match -- "does this code do what it
claims to do" is a semantic judgment, not a regex or a registry lookup."""

import json
import os
import re

_SYSTEM_PROMPT = """You are a meticulous code reviewer looking for \
silently-wrong logic: code that would pass a casual test suite but \
contradicts what the commit message or docstrings say it should do. \
Given a commit message and a unified diff, list any places where the \
implementation appears to contradict the stated intent. Respond with ONLY \
JSON: a list of objects with keys "file", "line" (integer or null), and \
"message" (a one-sentence explanation of the contradiction). If nothing in \
the diff contradicts the stated intent, respond with an empty JSON list: []."""

DEFAULT_MODEL = "claude-sonnet-5"


class IntentCheckSkipped(Exception):
    """Raised when the intent check cannot run and should be skipped."""


_FENCE_RE = re.compile(r"^```[\w-]*[ \t]*\n(.*?)\n?```$", re.DOTALL)


def _parse_response(text):
    """Parse the model's reply into a list of finding dicts.

    Tolerates a surrounding markdown code fence and prose around the JSON
    array. Raises IntentCheckSkipped rather than returning [] when the reply
    can't be understood, so an unparseable reply never looks like a pass."""
    if not isinstance(text, str) or not text.strip():
        raise IntentCheckSkipped("model returned an empty reply")

    s = text.strip()
    fence = _FENCE_RE.match(s)
    if fence:
        s = fence.group(1).strip()

    try:
        items = json.loads(s)
    except json.JSONDecodeError:
        # Fall back to the first '[' that starts a decodable JSON value.
        items = None
        decoder = json.JSONDecoder()
        start = s.find("[")
        while start != -1:
            try:
                items, _ = decoder.raw_decode(s, start)
                break
            except json.JSONDecodeError:
                start = s.find("[", start + 1)
        if items is None:
            raise IntentCheckSkipped("could not parse model reply as JSON")

    if not isinstance(items, list) or not all(isinstance(i, dict) for i in items):
        raise IntentCheckSkipped("model reply was not a JSON list of objects")
    return items


def check(commit_message, diff_text, model=None):
    api_key = os.environ.get("ANTHROPIC_API_KEY")
    if not api_key:
        raise IntentCheckSkipped("ANTHROPIC_API_KEY is not set")

    try:
        import anthropic
    except ImportError as e:
        raise IntentCheckSkipped(
            "the 'anthropic' package is not installed (pip install anthropic)"
        ) from e

    from ..report import Finding

    if not diff_text.strip():
        return []

    client = anthropic.Anthropic(api_key=api_key)
    model = model or os.environ.get("VIBEAUDIT_MODEL", DEFAULT_MODEL)

    try:
        response = client.messages.create(
            model=model,
            max_tokens=1024,
            system=_SYSTEM_PROMPT,
            messages=[{
                "role": "user",
                "content": f"Commit message:\n{commit_message}\n\nDiff:\n{diff_text}",
            }],
        )
    except getattr(anthropic, "APIError", ()) as e:
        # Report only the error type and status code: the exception text
        # could echo request details, and must never leak the API key.
        reason = f"Claude API call failed: {type(e).__name__}"
        status = getattr(e, "status_code", None)
        if status is not None:
            reason += f" (status {status})"
        raise IntentCheckSkipped(reason) from e

    text = "".join(
        block.text for block in response.content if getattr(block, "type", None) == "text"
    )

    items = _parse_response(text)

    findings = []
    for item in items:
        findings.append(Finding(
            category="intent",
            severity="medium",
            file=item.get("file", "unknown"),
            line=item.get("line"),
            message=item.get("message", "logic may contradict stated intent"),
        ))
    return findings
