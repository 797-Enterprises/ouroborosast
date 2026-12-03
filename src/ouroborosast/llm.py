"""Claude client: structured outputs, on-disk response cache, spend tracking.

Agents depend on the ``LLM`` protocol, not on the SDK, so tests can inject a fake and
the loop never needs network access to be exercised.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import tempfile
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal, Protocol, TypeVar

import anthropic
from pydantic import BaseModel

from .config import Effort, HarnessConfig

log = logging.getLogger(__name__)

T = TypeVar("T", bound=BaseModel)
Role = Literal["worker", "judge"]

# USD per million tokens (input, output). Used only for the spend guard; keep in sync
# with https://platform.claude.com/docs/en/about-claude/pricing.
PRICING: dict[str, tuple[float, float]] = {
    "claude-sonnet-5-5": (2.0, 10.0),
    "claude-opus-5-5": (4.0, 20.0),
    "claude-haiku-5-5": (0.10, 0.50),
    "claude-fable-5-2": (8.0, 40.0),
}
_FALLBACK_BETA = "server-side-fallback-2026-07-01"
# Bump when prompts change in a way that should invalidate cached responses.
PROMPT_VERSION = "1"  # system prompt + schema are already in the key; bump only for other changes


class LLMRefusal(RuntimeError):
    """The model (and any fallback) declined. Callers must fail safe."""


class BudgetExceeded(RuntimeError):
    pass


class ApiLimitReached(RuntimeError):
    """The API refused for account reasons (usage limit, credit, billing). Nothing in this run can fix it."""


# Stable ``error.details.error_code`` values that mean the account, not the request, is the problem.
_LIMIT_CODES = {
    "enforced_spend_limit_reached",
    "contract_spend_limit_reached",
    "linked_organization_spend_limit_reached",
    "linked_organization_billing_unavailable",
    "organization_on_hold",
}
# Fallback for responses without a code (the console usage-limit 400 carries only a message).
_LIMIT_MARKERS = ("usage limit", "spend limit", "credit balance")


def _account_limit(e: anthropic.APIStatusError) -> str | None:
    """The API's message when ``e`` is an account-level limit, else None."""
    msg = e.api_message or str(e)
    if isinstance(e, anthropic.PaymentRequiredError) or e.type == "billing_error" or e.error_code in _LIMIT_CODES:
        return msg
    if isinstance(e, anthropic.BadRequestError) and any(m in msg.lower() for m in _LIMIT_MARKERS):
        return msg
    return None


class LLM(Protocol):
    async def structured(
        self, *, role: Role, task: str, system: str, user: str, schema: type[T], effort: Effort | None = None
    ) -> T: ...

    @property
    def usage(self) -> Usage: ...


@dataclass
class UsageLine:
    """Token and cost totals for one slice of a run (a task, a model, an iteration)."""

    calls: int = 0
    cache_hits: int = 0
    input_tokens: int = 0  # uncached input
    cache_read_tokens: int = 0
    cache_write_tokens: int = 0
    output_tokens: int = 0  # includes thinking
    cost_usd: float = 0.0

    def merge(self, other: UsageLine) -> None:
        for k in ("calls", "cache_hits", "input_tokens", "cache_read_tokens", "cache_write_tokens", "output_tokens"):
            setattr(self, k, getattr(self, k) + getattr(other, k))
        self.cost_usd += other.cost_usd

    def minus(self, other: UsageLine) -> UsageLine:
        d = UsageLine()
        for k in ("calls", "cache_hits", "input_tokens", "cache_read_tokens", "cache_write_tokens", "output_tokens"):
            setattr(d, k, getattr(self, k) - getattr(other, k))
        d.cost_usd = self.cost_usd - other.cost_usd
        return d

    def as_dict(self) -> dict[str, float | int]:
        return {
            "calls": self.calls,
            "cache_hits": self.cache_hits,
            "input_tokens": self.input_tokens,
            "cache_read_tokens": self.cache_read_tokens,
            "cache_write_tokens": self.cache_write_tokens,
            "output_tokens": self.output_tokens,
            "cost_usd": round(self.cost_usd, 4),
        }


def price(model: str, inp: int, out: int, cache_read: int = 0, cache_write: int = 0) -> float:
    """List-price estimate. Cache reads bill at 0.1x input, 5-minute cache writes at 1.25x."""
    pin, pout = PRICING.get(model, (4.0, 20.0))  # unknown model: price conservatively
    return (inp + cache_read * 0.1 + cache_write * 1.25) / 1e6 * pin + out / 1e6 * pout


@dataclass
class Usage:
    """Running totals, broken down by task and by model."""

    cost_basis: str = "price-table estimate"
    total: UsageLine = field(default_factory=UsageLine)
    by_task: dict[str, UsageLine] = field(default_factory=dict)
    by_model: dict[str, UsageLine] = field(default_factory=dict)

    # Totals kept as attributes for callers that only need the headline numbers.
    @property
    def calls(self) -> int:
        return self.total.calls

    @property
    def cache_hits(self) -> int:
        return self.total.cache_hits

    @property
    def input_tokens(self) -> int:
        return self.total.input_tokens + self.total.cache_read_tokens + self.total.cache_write_tokens

    @property
    def output_tokens(self) -> int:
        return self.total.output_tokens

    @property
    def cost_usd(self) -> float:
        return self.total.cost_usd

    def _lines(self, model: str, task: str) -> list[UsageLine]:
        return [self.total, self.by_task.setdefault(task, UsageLine()), self.by_model.setdefault(model, UsageLine())]

    def add(
        self,
        model: str,
        task: str,
        inp: int,
        out: int,
        *,
        cache_read: int = 0,
        cache_write: int = 0,
        cost: float | None = None,
    ) -> None:
        line = UsageLine(
            calls=1,
            input_tokens=inp,
            cache_read_tokens=cache_read,
            cache_write_tokens=cache_write,
            output_tokens=out,
            cost_usd=price(model, inp, out, cache_read, cache_write) if cost is None else cost,
        )
        for target in self._lines(model, task):
            target.merge(line)

    def hit(self, model: str, task: str) -> None:
        for target in self._lines(model, task):
            target.cache_hits += 1

    def snapshot(self) -> UsageLine:
        s = UsageLine()
        s.merge(self.total)
        return s

    def as_dict(self) -> dict[str, object]:
        return {
            "cost_basis": self.cost_basis,
            **self.total.as_dict(),
            "estimated_cost_usd": round(self.total.cost_usd, 4),
            "by_task": {k: v.as_dict() for k, v in sorted(self.by_task.items())},
            "by_model": {k: v.as_dict() for k, v in sorted(self.by_model.items())},
        }


def cache_path(
    cache_dir: Path, model: str, effort: str, system: str, user: str, schema: type[BaseModel], scope: str = ""
) -> Path:
    """Cache file for one request. ``scope`` set to a per-run value keeps the entry to that run."""
    h = hashlib.sha256()
    for part in (
        PROMPT_VERSION,
        scope,
        model,
        effort,
        schema.__name__,
        json.dumps(schema.model_json_schema()),
        system,
        user,
    ):
        h.update(part.encode())
        h.update(b"\0")
    return cache_dir / f"{h.hexdigest()}.json"


def run_scope(cfg: HarnessConfig, task: str, run: str) -> str:
    """Proposals are cached within a run only.

    A rejected rule proposal replayed from the cache in the next run is rejected again for
    the same reasons, so on unchanged code every retry across runs was a no-op. Triage,
    review, verification and the judge stay cached across runs: same input, same answer
    is what they should give.
    """
    return run if task.split(":", 1)[0] in cfg.run_scoped_cache_tasks else ""


class AnthropicLLM:
    def __init__(self, cfg: HarnessConfig, client: anthropic.AsyncAnthropic | None = None) -> None:
        self.cfg = cfg
        self.client = client or anthropic.AsyncAnthropic(max_retries=4)
        self._sem = asyncio.Semaphore(cfg.concurrency)
        self._usage = Usage()
        self._limit: str | None = None  # set once the API reports an account limit; later calls fail fast
        self.cache_dir = cfg.llm_cache
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self._run = uuid.uuid4().hex  # one client per run

    @property
    def usage(self) -> Usage:
        return self._usage

    def _model(self, role: Role) -> tuple[str, Effort]:
        if role == "judge":
            return self.cfg.judge_model, self.cfg.judge_effort
        return self.cfg.model, self.cfg.effort

    async def structured(
        self, *, role: Role, task: str, system: str, user: str, schema: type[T], effort: Effort | None = None
    ) -> T:
        model, default_effort = self._model(role)
        effort = effort or default_effort
        cache = cache_path(self.cache_dir, model, effort, system, user, schema, run_scope(self.cfg, task, self._run))
        if cache.exists():
            self._usage.hit(model, task)
            return schema.model_validate_json(cache.read_text())
        if self._usage.cost_usd >= self.cfg.max_cost_usd:
            raise BudgetExceeded(f"estimated spend ${self._usage.cost_usd:.2f} reached cap ${self.cfg.max_cost_usd}")
        if self._limit is not None:
            raise ApiLimitReached(self._limit)

        kwargs: dict[str, object] = {}
        if self.cfg.server_side_fallback:
            kwargs = {"betas": [_FALLBACK_BETA], "fallbacks": "default"}
        async with self._sem:
            try:
                resp = await self.client.beta.messages.parse(
                    model=model,
                    max_tokens=self.cfg.max_tokens,
                    system=[{"type": "text", "text": system, "cache_control": {"type": "ephemeral"}}],
                    messages=[{"role": "user", "content": user}],
                    output_config={"effort": effort},
                    output_format=schema,
                    **kwargs,  # type: ignore[arg-type]
                )
            except (anthropic.BadRequestError, anthropic.PaymentRequiredError) as e:
                if (limit := _account_limit(e)) is not None:
                    if self._limit is None:
                        log.error("API account limit (task=%s): %s", task, limit)
                    self._limit = limit
                    raise ApiLimitReached(limit) from e
                log.exception("bad request for task=%s model=%s", task, model)
                raise
            except anthropic.RateLimitError:
                log.warning("rate limited after SDK retries (task=%s)", task)
                raise
            except anthropic.APIConnectionError:
                log.warning("connection error after SDK retries (task=%s)", task)
                raise

        self._usage.add(
            resp.model or model,
            task,
            resp.usage.input_tokens,
            resp.usage.output_tokens,
            cache_read=resp.usage.cache_read_input_tokens or 0,
            cache_write=resp.usage.cache_creation_input_tokens or 0,
        )
        if resp.stop_reason == "refusal":
            cat = getattr(resp.stop_details, "category", None) if resp.stop_details else None
            raise LLMRefusal(f"{task}: model declined (category={cat})")
        if resp.stop_reason == "max_tokens":
            raise LLMRefusal(f"{task}: output truncated at max_tokens={self.cfg.max_tokens}")
        parsed = resp.parsed_output
        if parsed is None:
            raise LLMRefusal(f"{task}: no structured output returned")
        cache.write_text(parsed.model_dump_json())
        return parsed


# Rough output-token allowance per call (visible output + adaptive thinking). Used only
# for dry-run cost estimates; real runs bill from response.usage.
_DRY_RUN_OUTPUT_TOKENS = {
    "triage": 1500,
    "verify": 1500,
    "scan": 2500,
    "tune": 4000,
    "author": 4000,
    "judge": 2500,
    "repair": 1500,
}


class DryRunLLM:
    """Offline stand-in: records every prompt instead of sending it, returns fail-safe answers.

    Everything deterministic (OpenGrep, OPA, matching, reports, SARIF) still runs for real.
    The neutral answers are chosen so nothing gets suppressed or written: triage returns no
    verdict (the finding stays visible), the scanner reports nothing, the proposers decline,
    and the judge rejects. Input tokens are estimated at ~4 characters per token.
    """

    def __init__(self, cfg: HarnessConfig, prompt_dir: Path) -> None:
        self.cfg = cfg
        self.prompt_dir = prompt_dir
        prompt_dir.mkdir(parents=True, exist_ok=True)
        self._usage = Usage(cost_basis="dry-run estimate (~4 chars/token, fixed output allowance)")
        self._n = 0

    @property
    def usage(self) -> Usage:
        return self._usage

    async def structured(
        self, *, role: Role, task: str, system: str, user: str, schema: type[T], effort: Effort | None = None
    ) -> T:
        model = self.cfg.judge_model if role == "judge" else self.cfg.model
        self._n += 1
        name = f"{self._n:04d}-{task.replace(':', '-')}.md"
        (self.prompt_dir / name).write_text(
            f"# {task} -> {model} ({schema.__name__})\n\n## system\n\n{system}\n\n## user\n\n{user}\n"
        )
        out_tokens = _DRY_RUN_OUTPUT_TOKENS.get(task.split(":")[0], 2000)
        self._usage.add(model, task, (len(system) + len(user)) // 4, out_tokens)
        return schema.model_validate(_neutral(schema.__name__))


def _neutral(schema_name: str) -> dict[str, object]:
    answers: dict[str, dict[str, object]] = {
        "TriageOutput": {"verdicts": []},
        "ScanOutput": {"findings": []},
        "RuleTuneOutput": {"can_tune": False, "reasoning": "dry run"},
        "RuleAuthorOutput": {"feasible": False, "feasibility_reasoning": "dry run"},
        "JudgeOutput": {
            "decision": "reject",
            "posture_impact": "neutral",
            "overfitting_risk": "high",
            "generalizes": False,
            "concerns": ["dry run"],
            "rationale": "dry run",
        },
    }
    return answers[schema_name]


class ClaudeCodeLLM:
    """Backend that calls the local Claude Code CLI (``claude -p``) instead of the API.

    It authenticates with whatever Claude Code is logged in as, including a Claude
    subscription, so no API key is needed. Each call is isolated: it runs in an empty
    directory with no tools, MCP servers, plugins, skills or user/project settings, so
    neither your CLAUDE.md nor repository files reach the model except through the
    prompt. Structured output comes from ``--json-schema``.
    ``total_cost_usd`` from the CLI is list-price-equivalent and feeds the same spend
    guard (on a subscription it is a proxy for quota, not a bill).
    """

    def __init__(self, cfg: HarnessConfig) -> None:
        self.cfg = cfg
        self._sem = asyncio.Semaphore(cfg.concurrency)
        self._usage = Usage(
            cost_basis="Claude Code CLI total_cost_usd (list-price equivalent; quota on a subscription)"
        )
        self.cache_dir = cfg.llm_cache
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self._run = uuid.uuid4().hex  # one client per run
        self._cwd = Path(tempfile.mkdtemp(prefix="ouroborosast-claude-"))

    @property
    def usage(self) -> Usage:
        return self._usage

    async def structured(
        self, *, role: Role, task: str, system: str, user: str, schema: type[T], effort: Effort | None = None
    ) -> T:
        model, default_effort = (
            (self.cfg.judge_model, self.cfg.judge_effort) if role == "judge" else (self.cfg.model, self.cfg.effort)
        )
        effort = effort or default_effort
        cache = cache_path(self.cache_dir, model, effort, system, user, schema, run_scope(self.cfg, task, self._run))
        if cache.exists():
            self._usage.hit(model, task)
            return schema.model_validate_json(cache.read_text())
        if self._usage.cost_usd >= self.cfg.max_cost_usd:
            raise BudgetExceeded(f"estimated spend ${self._usage.cost_usd:.2f} reached cap ${self.cfg.max_cost_usd}")
        cmd = [
            self.cfg.claude_bin,
            "-p",
            "--output-format", "json",
            "--json-schema", json.dumps(schema.model_json_schema()),
            "--model", model,
            "--effort", effort,
            "--system-prompt", system,
            "--tools", "",
            "--setting-sources", "",
            "--strict-mcp-config",
            "--disable-slash-commands",
            "--no-session-persistence",
        ]  # fmt: skip
        env = {k: v for k, v in os.environ.items() if not k.startswith("OUROBOROSAST_")}
        async with self._sem:
            try:
                proc = await asyncio.create_subprocess_exec(
                    *cmd,
                    cwd=self._cwd,
                    env=env,
                    stdin=asyncio.subprocess.PIPE,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
            except FileNotFoundError as e:
                raise LLMRefusal(f"claude CLI not found: {self.cfg.claude_bin}") from e
            try:
                out, err = await asyncio.wait_for(proc.communicate(user.encode()), timeout=self.cfg.claude_timeout_s)
            except TimeoutError:
                proc.kill()
                raise LLMRefusal(f"{task}: claude CLI timed out after {self.cfg.claude_timeout_s}s") from None
        try:
            doc = json.loads(out.decode() or "{}")
        except json.JSONDecodeError:
            raise LLMRefusal(f"{task}: unparseable CLI output: {err.decode()[-500:]}") from None
        u = doc.get("usage") or {}
        self._usage.add(
            model,
            task,
            int(u.get("input_tokens", 0)),
            int(u.get("output_tokens", 0)),
            cache_read=int(u.get("cache_read_input_tokens", 0)),
            cache_write=int(u.get("cache_creation_input_tokens", 0)),
            cost=float(doc["total_cost_usd"]) if "total_cost_usd" in doc else None,
        )
        if proc.returncode != 0 or doc.get("is_error") or doc.get("structured_output") is None:
            detail = doc.get("result") or doc.get("subtype") or err.decode()[-500:]
            raise LLMRefusal(f"{task}: claude CLI returned no structured output ({detail})")
        parsed = schema.model_validate(doc["structured_output"])
        cache.write_text(parsed.model_dump_json())
        return parsed
