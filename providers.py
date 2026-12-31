#!/usr/bin/env python3
"""AI provider adapter layer for Agentra.

The deterministic rule engine is the default provider and needs no keys.
A future external LLM provider implements the same interface; it may only
*propose* a reply/action. Trusted server services still validate
permissions, approvals, versions, and booking conflicts before execution.
Selection: AGENTRA_AI_PROVIDER=deterministic (default). Any other value
fails closed to deterministic with a recorded warning, never to a
half-configured external call.
"""
import os
from integrations import OpenAICompatibleProvider


class AIProvider:
    name = "base"
    model = "none"
    requires_key = False

    def reply(self, conn, tenant, conversation_id, customer_id, text):
        raise NotImplementedError

    def status(self):
        return {"provider": self.name, "model": self.model,
                "requires_key": self.requires_key,
                "proposal_only": True,
                "note_ar": "المزود يقترح فقط؛ التنفيذ لخدمات خادم موثوقة تتحقق من الصلاحيات والموافقات والتعارض"}


class DeterministicProvider(AIProvider):
    """Wraps the in-repo rule engine (server.agent_reply)."""
    name = "deterministic"
    model = "agentra-rules-v2"
    requires_key = False

    def __init__(self, engine):
        self._engine = engine

    def reply(self, conn, tenant, conversation_id, customer_id, text):
        reply, meta = self._engine(conn, tenant, conversation_id, customer_id, text)
        meta = dict(meta or {})
        meta.setdefault("provider", self.name)
        meta.setdefault("model", self.model)
        return reply, meta


class ExternalProviderStub(AIProvider):
    """Placeholder contract for a future LLM provider. Never called unless
    explicitly implemented and configured with credentials via a secure
    store; raising here is intentional fail-closed behaviour."""
    name = "external-stub"
    model = "unconfigured"
    requires_key = True

    def reply(self, conn, tenant, conversation_id, customer_id, text):
        raise RuntimeError("external AI provider is not configured")


def get_provider(engine):
    requested = os.environ.get("AGENTRA_AI_PROVIDER", "deterministic").strip().lower()
    if requested in ("", "deterministic", "rules"):
        return DeterministicProvider(engine)
    if requested in ("openai", "openai-compatible"):
        return OpenAICompatibleProvider(engine)  # falls back deterministically without a key
    # Unknown/unconfigured provider: fail closed to deterministic.
    provider = DeterministicProvider(engine)
    provider.fallback_warning = f"provider '{requested}' not configured; using deterministic"
    return provider
