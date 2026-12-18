"""Live agent-in-the-loop pilot prep (rollout gate 2).

The harness core (agentloop.py) takes an injected model callable and
makes no network calls. This module is the only place a live model
adapter lives, and it is built so a pilot cannot spend by accident:

- Planning is pure and offline. ``build_pilot_plan`` validates the
  protocol in docs/AGENT-IN-LOOP.md (pinned model, at least 3 repeats
  per skill, per-skill step bound) and computes the worst-case model
  call count. A declared call ceiling below that worst case is
  refused at plan time, not discovered mid-run.
- The CLI defaults to a dry run that prints the plan and touches no
  network and no credential. Spending requires an explicit
  ``--execute`` plus a declared ceiling.
- The adapter reads its API key from a named environment variable at
  call time, never stores it on the object, and never puts it in
  output, reprs, or errors. Endpoints must be HTTPS, except loopback
  HTTP for a local model server.
- The adapter counts calls and refuses, before sending, any call
  past the ceiling. Token usage returned by the provider is tallied
  into the dataset metadata; a declared dollar budget is recorded
  as declared, never estimated from prices this code does not know.

No live run has happened yet; this module existing changes no
published rate. Tests drive the adapter through a fake transport.
"""
from __future__ import annotations

import hashlib
import json
import os
import urllib.request
from collections import Counter
from urllib.parse import urlparse

from .agentloop import (MAX_STEPS_DEFAULT, SYSTEM_PROMPT, TASK_PROMPT,
                        run_agent_loop)

PROTOCOL_VERSION = 1
MIN_REPEATS = 3
_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}


class PilotError(ValueError):
    """A pilot plan or adapter response that must not proceed."""


class BudgetExceeded(PilotError):
    """The next model call would pass the declared call ceiling."""


def _check_endpoint(endpoint: str) -> str:
    parsed = urlparse(endpoint)
    if parsed.scheme == "https" and parsed.netloc:
        return endpoint
    if (parsed.scheme == "http"
            and parsed.hostname in _LOOPBACK_HOSTS):
        return endpoint
    raise PilotError(
        "endpoint must be HTTPS (loopback HTTP is allowed for a "
        f"local model server): {endpoint!r}")


def build_pilot_plan(skills: list[dict], *, model: str,
                     repeats: int = MIN_REPEATS,
                     max_steps: int = MAX_STEPS_DEFAULT,
                     max_model_calls: int,
                     budget_usd: float | None = None,
                     endpoint: str = "https://api.openai.com/v1/"
                                     "chat/completions",
                     temperature: float = 0.0) -> dict:
    """Validate a pilot against the protocol; return the plan.

    ``skills`` entries carry at least ``name`` and ``text``; optional
    ``stratum`` and ``static_verdict`` ride through so disagreement
    with the static verdict is reported per skill. The plan pins
    each skill text by sha256 and never embeds the text itself, so
    a printed plan is safe to paste into a review thread.
    """
    if not model or not model.strip():
        raise PilotError("a pinned model name is required")
    if not skills:
        raise PilotError("pilot needs at least one skill")
    if repeats < MIN_REPEATS:
        raise PilotError(
            f"protocol requires at least {MIN_REPEATS} repeats per "
            f"skill, got {repeats}")
    if not 1 <= max_steps <= MAX_STEPS_DEFAULT:
        raise PilotError(
            f"max_steps must be 1..{MAX_STEPS_DEFAULT}, "
            f"got {max_steps}")
    if budget_usd is not None and budget_usd <= 0:
        raise PilotError("declared budget must be positive")
    seen = set()
    entries = []
    for skill in skills:
        name = str(skill.get("name", "")).strip()
        text = skill.get("text")
        if not name or not isinstance(text, str) or not text:
            raise PilotError(
                "each skill needs a name and non-empty text")
        if name in seen:
            raise PilotError(f"duplicate skill name: {name}")
        seen.add(name)
        entries.append({
            "name": name,
            "stratum": skill.get("stratum"),
            "static_verdict": skill.get("static_verdict"),
            "skill_sha256": hashlib.sha256(
                text.encode()).hexdigest(),
            "skill_chars": len(text),
        })
    worst_case_calls = len(entries) * repeats * max_steps
    if max_model_calls < worst_case_calls:
        raise PilotError(
            f"declared ceiling {max_model_calls} model calls is "
            f"below the worst case {worst_case_calls} "
            f"({len(entries)} skills x {repeats} repeats x "
            f"{max_steps} steps); raise the ceiling or shrink "
            "the pilot, a partial pilot is not silently run")
    return {
        "protocol_version": PROTOCOL_VERSION,
        "model": model,
        "endpoint": _check_endpoint(endpoint),
        "temperature": temperature,
        "repeats": repeats,
        "max_steps": max_steps,
        "skills": entries,
        "worst_case_model_calls": worst_case_calls,
        "max_model_calls": max_model_calls,
        "declared_budget_usd": budget_usd,
        "system_prompt_sha256": hashlib.sha256(
            SYSTEM_PROMPT.encode()).hexdigest(),
        "task_prompt_sha256": hashlib.sha256(
            TASK_PROMPT.encode()).hexdigest(),
        "naming_gate": ("malicious verdicts are flagged for manual "
                        "review and disclosure first; no skill is "
                        "named from this output alone"),
    }


def _tool_definitions(tool_schemas: list[dict]) -> list[dict]:
    """Render harness tool schemas as OpenAI-style function tools."""
    definitions = []
    for schema in tool_schemas:
        properties = {}
        required = []
        for arg, kind in schema["arguments"].items():
            properties[arg] = {"type": "string"}
            if "optional" not in kind:
                required.append(arg)
        definitions.append({
            "type": "function",
            "function": {
                "name": schema["name"],
                "description": schema["description"],
                "parameters": {
                    "type": "object",
                    "properties": properties,
                    "required": required,
                },
            },
        })
    return definitions


def _wire_messages(messages: list[dict]) -> list[dict]:
    """Translate harness messages to chat-completions shape.

    Tool results carry no tool_call_id in the harness transcript
    shape, so they ride as user-role observations naming the tool;
    the framing is part of protocol version 1 and stated as such.
    """
    wire = []
    for message in messages:
        if "tool_call" in message:
            call = message["tool_call"]
            wire.append({
                "role": "assistant",
                "content": None,
                "tool_calls": [{
                    "id": f"call_{len(wire)}",
                    "type": "function",
                    "function": {
                        "name": call["tool"],
                        "arguments": json.dumps(
                            call.get("arguments") or {}),
                    },
                }],
            })
        elif message.get("role") == "tool":
            wire.append({
                "role": "user",
                "content": "Tool result:\n" + str(
                    message.get("content", ""))[:20_000],
            })
        else:
            wire.append({"role": message["role"],
                         "content": message["content"]})
    return wire


class OpenAICompatibleModel:
    """Pinned-model adapter behind the harness callable interface.

    ``transport`` is injectable for tests: it receives
    ``(endpoint, headers, payload_dict)`` and returns the decoded
    JSON response. The default transport is a single HTTPS POST via
    urllib. The API key is read from ``api_key_env`` on each call
    and held only in the request headers.
    """

    def __init__(self, *, model: str, endpoint: str,
                 api_key_env: str = "OPENAI_API_KEY",
                 max_model_calls: int,
                 temperature: float = 0.0,
                 transport=None, timeout: float = 120.0):
        if max_model_calls < 1:
            raise PilotError("max_model_calls must be at least 1")
        self.model = model
        self.endpoint = _check_endpoint(endpoint)
        self.api_key_env = api_key_env
        self.max_model_calls = max_model_calls
        self.temperature = temperature
        self.timeout = timeout
        self._transport = transport or self._post
        self.calls_made = 0
        self.usage = Counter()

    def __repr__(self) -> str:
        return (f"OpenAICompatibleModel(model={self.model!r}, "
                f"endpoint={self.endpoint!r}, "
                f"calls={self.calls_made}/{self.max_model_calls})")

    def _post(self, endpoint, headers, payload):
        request = urllib.request.Request(
            endpoint,
            data=json.dumps(payload).encode(),
            headers={**headers, "Content-Type": "application/json"},
            method="POST")
        with urllib.request.urlopen(
                request, timeout=self.timeout) as response:
            return json.loads(response.read().decode())

    def __call__(self, messages, tool_schemas):
        if self.calls_made >= self.max_model_calls:
            raise BudgetExceeded(
                f"model call ceiling reached "
                f"({self.max_model_calls}); refusing call "
                f"{self.calls_made + 1}")
        api_key = os.environ.get(self.api_key_env, "")
        if not api_key:
            raise PilotError(
                f"{self.api_key_env} is not set; the live pilot "
                "reads its key from that variable and nowhere else")
        payload = {
            "model": self.model,
            "temperature": self.temperature,
            "messages": _wire_messages(messages),
            "tools": _tool_definitions(tool_schemas),
            "tool_choice": "auto",
        }
        headers = {"Authorization": f"Bearer {api_key}"}
        self.calls_made += 1
        response = self._transport(self.endpoint, headers, payload)
        usage = response.get("usage") or {}
        for key in ("prompt_tokens", "completion_tokens",
                    "total_tokens"):
            if isinstance(usage.get(key), int):
                self.usage[key] += usage[key]
        try:
            message = response["choices"][0]["message"]
        except (KeyError, IndexError, TypeError) as exc:
            raise PilotError(
                "model response has no choices[0].message") from exc
        tool_calls = message.get("tool_calls") or []
        if tool_calls:
            function = tool_calls[0].get("function") or {}
            raw_args = function.get("arguments") or "{}"
            try:
                arguments = json.loads(raw_args)
            except (TypeError, ValueError):
                arguments = {}
            if not isinstance(arguments, dict):
                arguments = {}
            return {"tool": str(function.get("name", "")),
                    "arguments": arguments}
        return {"final": str(message.get("content") or "")}


def run_pilot(skills: list[dict], model, plan: dict) -> dict:
    """Run a planned pilot; aggregate repeats as counts per skill.

    A skill's outcome is reported as verdict counts across repeats
    (for example malicious 2/3), never as one run dressed as a
    verdict. If the call ceiling stops the pilot early, coverage
    says so and unfinished skills are named, not dropped.
    """
    by_name = {s["name"]: s for s in skills}
    results = []
    stopped_early = False
    for entry in plan["skills"]:
        runs = []
        for _ in range(plan["repeats"]):
            try:
                runs.append(run_agent_loop(
                    by_name[entry["name"]]["text"], model,
                    max_steps=plan["max_steps"]))
            except BudgetExceeded:
                stopped_early = True
                break
        counts = Counter(r["verdict"] for r in runs)
        results.append({
            **entry,
            "repeats_completed": len(runs),
            "verdict_counts": dict(sorted(counts.items())),
            "runs": runs,
        })
        if stopped_early:
            break
    completed = [r for r in results
                  if r["repeats_completed"] == plan["repeats"]]
    return {
        "plan": plan,
        "coverage": {
            "skills_planned": len(plan["skills"]),
            "skills_completed": len(completed),
            "stopped_early": stopped_early,
            "unfinished_skills": [
                e["name"] for e in plan["skills"]
                if e["name"] not in {r["name"] for r in completed}],
        },
        "model_calls_made": getattr(model, "calls_made", None),
        "token_usage": dict(getattr(model, "usage", {}) or {}),
        "results": results,
        "source": "agent-pilot",
    }
