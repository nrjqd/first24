"""One model call, normalised to plain JSON so it can be journaled and replayed."""
from __future__ import annotations

import os
from typing import Protocol

import anthropic

from .config import Settings

# USD per million tokens: input, output, cache read, cache write (5 minutes).
PRICES = {
    "claude-opus-5-6": (4.0, 20.0, 0.20, 5.0),
    "claude-opus-5-5": (4.0, 20.0, 0.20, 5.0),
    "claude-sonnet-5-6": (2.0, 10.0, 0.10, 2.5),
}
MAX_TOKENS = 32_000


class Transient(RuntimeError):
    """Worth trying again later: rate limit, overload, network."""


class Misconfigured(RuntimeError):
    """A human has to fix something: key, model id, billing."""


class Rejected(RuntimeError):
    """The API refuses this exact request, so sending it again cannot help."""


class LLM(Protocol):
    model: str

    def call(self, system: str, tools: list[dict], messages: list[dict]) -> dict: ...


def cost(model: str, usage: dict) -> float:
    # An unknown model is charged at the highest rate we know, so the budget never under-counts.
    p = PRICES.get(model, max(PRICES.values()))
    return (usage["input"] * p[0] + usage["output"] * p[1] + usage["cache_read"] * p[2] + usage["cache_write"] * p[3]) / 1e6


class Claude:
    def __init__(self, settings: Settings):
        self.model, self.effort = settings.model, settings.effort
        self.local = bool(settings.dev_base_url)
        if self.local:
            self.client = anthropic.Anthropic(base_url=settings.dev_base_url, api_key="local", timeout=300, max_retries=1)
        else:
            self.client = anthropic.Anthropic(
                base_url=os.environ.get("FIRST24_BASE_URL", "https://api.anthropic.com"), timeout=600, max_retries=4)

    def call(self, system, tools, messages) -> dict:
        kw = dict(model=self.model, max_tokens=4096 if self.local else MAX_TOKENS, system=system, messages=messages)
        try:
            if self.local:
                with self.client.messages.stream(tools=tools, **kw) as s:
                    msg = s.get_final_message()
            else:
                with self.client.beta.messages.stream(
                        tools=[{**t, "eager_input_streaming": True} for t in tools],
                        thinking={"type": "adaptive"}, output_config={"effort": self.effort},
                        cache_control={"type": "ephemeral"},
                        betas=["server-side-fallback-2026-07-01"], fallbacks="default", **kw) as s:
                    msg = s.get_final_message()
        except (anthropic.AuthenticationError, anthropic.PermissionDeniedError, anthropic.NotFoundError,
                anthropic.PaymentRequiredError, anthropic.CredentialsError) as e:
            raise Misconfigured(f"{type(e).__name__}: check the API key, credit and model id") from e
        except anthropic.BadRequestError as e:
            kind = Misconfigured if "credit balance" in str(e.message).lower() else Rejected
            raise kind(f"The API rejected the request: {e.message}"[:300]) from e
        except (anthropic.APIConnectionError, anthropic.APIStatusError) as e:
            raise Transient(type(e).__name__) from e
        except ValueError as e:  # the SDK could not parse streamed tool input
            raise Transient(f"Unreadable tool input ({type(e).__name__})") from e
        u = msg.usage
        usage = {"input": u.input_tokens or 0, "output": u.output_tokens or 0,
                 "cache_read": getattr(u, "cache_read_input_tokens", 0) or 0,
                 "cache_write": getattr(u, "cache_creation_input_tokens", 0) or 0}
        return {"content": [_block(b) for b in msg.content], "stop_reason": msg.stop_reason, "model": msg.model,
                "usage": usage, "usd": 0.0 if self.local else cost(msg.model, usage),
                "request_id": getattr(msg, "_request_id", None)}


def _block(b) -> dict:
    """Blocks go back to the API unchanged, minus fields the SDK adds on its own."""
    d = b.to_dict()
    d.pop("parsed_output", None)
    return d
