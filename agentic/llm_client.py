"""
Multi-provider LLM client using LiteLLM.

Supports: OpenRouter, AWS Bedrock, Anthropic, Azure OpenAI, Vertex AI

Features:
- Provider abstraction (easy to switch providers)
- Automatic fallback (OpenRouter free tier: Gemma → Nemotron → Bedrock)
- Cost tracking and usage statistics
- LLM as Judge verification workflow
- Backward-compatible wrappers for existing code

Usage:
    >>> from agentic.llm_client import LLMClient
    >>> client = LLMClient()
    >>> response = client.generate(
    ...     prompt="Analyze this architecture...",
    ...     system_message="You are a threat analyst."
    ... )
    >>> print(response.content)
"""

import logging
import os
import re
import time
from pathlib import Path
from typing import Optional, Dict, Any, List, Literal
from dataclasses import dataclass, field
from enum import Enum

import litellm
from litellm.exceptions import RateLimitError

from agentic.helper import (
    load_env,
    get_openrouter_api_key,
    get_aws_bedrock_api_key,
    get_aws_region,
    get_llm_provider,
    get_llm_verifier_provider
)

logger = logging.getLogger(__name__)

# Provider types
class LLMProvider(str, Enum):
    """Supported LLM providers.

    Values must match the keys in agentic/providers.PROVIDER_MANIFEST.
    To add a new provider: add to PROVIDER_MANIFEST first, then add the
    enum value here. The elif chains in from_env/validate/_call_litellm
    are gone — all logic reads from the manifest.
    """
    HETZNER    = "hetzner"
    OPENROUTER = "openrouter"
    BEDROCK    = "bedrock"
    ANTHROPIC  = "anthropic"
    AZURE      = "azure"
    VERTEX     = "vertex"
    GEMINI     = "gemini"


from agentic.providers import PROVIDER_MANIFEST as _PM

# PROVIDER_MODELS — derived from manifest, kept for backward compatibility
PROVIDER_MODELS = {
    LLMProvider(name): manifest["models"]
    for name, manifest in _PM.items()
    if manifest.get("active", False) and name in [p.value for p in LLMProvider]
}

# OpenRouter free tier fallback chain (backward compat alias)
OPENROUTER_FALLBACK_MODELS = [
    _PM["openrouter"]["models"]["default"],
]


@dataclass
class ProviderConfig:
    """Configuration for a specific LLM provider."""
    provider: LLMProvider
    api_key: Optional[str] = None
    region: Optional[str] = None  # For AWS Bedrock
    endpoint: Optional[str] = None  # For custom endpoints
    extra_headers: Optional[Dict[str, str]] = None
    cost_per_1k_tokens: Optional[float] = None  # For cost tracking

    @classmethod
    def from_env(cls, provider: LLMProvider) -> "ProviderConfig":
        """Load provider config from the manifest. No elif chains — all providers
        are configured in agentic/providers.PROVIDER_MANIFEST."""
        from agentic.providers import get_manifest, resolve_api_key, base_url_for
        load_env()

        m = get_manifest(provider.value)
        if not m:
            raise ValueError(
                f"Unknown provider '{provider.value}'. "
                f"Add it to agentic/providers.PROVIDER_MANIFEST first."
            )

        api_key  = resolve_api_key(provider.value)
        region   = os.getenv(m["region_env"]) if m.get("region_env") else None
        endpoint = base_url_for(provider.value) or None

        return cls(
            provider          = provider,
            api_key           = api_key,
            region            = region,
            endpoint          = endpoint,
            extra_headers     = dict(m.get("extra_headers", {})) or None,
            cost_per_1k_tokens = m.get("cost_per_1k"),
        )

    def validate(self) -> bool:
        """Validate provider configuration against the manifest."""
        from agentic.providers import get_manifest
        m = get_manifest(self.provider.value)
        if not m:
            return False

        key_env = m.get("api_key_env")
        if key_env is None:
            # No key needed (Vertex GCP credentials, local Ollama)
            # For Vertex: check GOOGLE_APPLICATION_CREDENTIALS separately
            if self.provider.value == "vertex":
                return os.getenv("GOOGLE_APPLICATION_CREDENTIALS") is not None
            return True   # local provider, no key required

        return self.api_key is not None


_PRICE_PATH = Path(__file__).resolve().parents[1] / "policies" / "model_prices.yaml"
_PRICE_PREFIXES = ("openrouter/", "openai/", "gemini/", "anthropic/", "hetzner/", "bedrock/", "vertex_ai/", "azure/")
_PRICES: Optional[dict] = None


def _norm_model(model: str) -> str:
    m = (model or "").strip().lower()
    for p in _PRICE_PREFIXES:
        if m.startswith(p):
            m = m[len(p):]
            break
    return m


def _model_cost(model: str, prompt_tokens: int, completion_tokens: int):
    """Return (usd, known). A model with no price is (0.0, False): unknown, never mistaken for free."""
    global _PRICES
    m = _norm_model(model)
    if m.endswith(":free"):
        return 0.0, True
    if _PRICES is None:
        try:
            import yaml
            _PRICES = (yaml.safe_load(_PRICE_PATH.read_text()) or {}).get("models", {}) or {}
        except Exception:
            _PRICES = {}
    entry = _PRICES.get(m) or {}
    pp, cp = entry.get("prompt"), entry.get("completion")
    if pp is None or cp is None:
        return 0.0, False
    return (prompt_tokens * float(pp) + completion_tokens * float(cp)) / 1_000_000, True


@dataclass
class LLMResponse:
    """Structured response from LLM."""
    content: str
    provider: LLMProvider
    model: str
    tokens_used: int
    cost_usd: float
    latency_seconds: float
    prompt_tokens: int = 0
    completion_tokens: int = 0
    reasoning_tokens: int = 0      # hidden reasoning inside completion_tokens, when the provider reports it
    cost_known: bool = False       # False = no price on file (cost_usd 0.0 means unknown, not free)
    truncated: bool = False        # the model stopped because it hit max_tokens: the answer is incomplete
    max_tokens: int = 0            # the output budget actually sent
    calls: int = 1                 # requests made for this answer (2 after a cut-off retry)
    requested_model: str = ""      # set only when another model or provider answered instead
    fallback_reason: str = ""      # error class names from the failed attempt, never its message
    metadata: Dict[str, Any] = field(default_factory=dict)


# Below this a call is a short helper, not a long answer, and keeps the budget it asked for
_FLOOR_APPLIES_FROM = 4000


def _output_floor(model: str) -> int:
    """min_output_tokens for this model in policies/model_routing.yaml, else 0.

    A budget is a ceiling: unused tokens are not billed, so a model that reasons at
    length gets a higher one instead of paying for a cut-off answer and a second call.
    """
    try:
        import yaml
        path = Path(__file__).resolve().parents[1] / "policies" / "model_routing.yaml"
        for entry in (yaml.safe_load(path.read_text()).get("tested_models") or {}).values():
            if entry.get("model_id") == model:
                return int(entry.get("min_output_tokens") or 0)
    except Exception as exc:
        logger.debug("No output floor for %s: %s", model, exc)
    return 0


class LLMRefusalError(RuntimeError):
    """The model declined the request: there is no answer to use."""


def _refuse_check(response, model: str) -> None:
    """Raise on a refusal, so it is retried or reported instead of read as a blank answer."""
    try:
        reason = response.choices[0].finish_reason
    except (AttributeError, IndexError):
        return
    if reason == "refusal":
        raise LLMRefusalError(f"LLMRefusalError: {model} declined the request")


# Claude models that answer 400 to temperature, top_p or top_k. LiteLLM's drop_params does not know the newer ids.
_NO_SAMPLING = re.compile(r"claude-(?:(?:fable|mythos)-\d|opus-(?:4-[78]|[5-9])(?!\d)|(?:sonnet|haiku)-[5-9](?!\d))")


def generate_or_default(client, model: Optional[str], **kwargs):
    """client.generate on the named model. If it fails or declines, the default model answers,
    and the response says which model was asked for and why it was replaced."""
    try:
        return client.generate(model=model, **kwargs)
    except Exception as exc:
        if not model:
            raise
        logger.warning("%s gave no answer (%s), using the default model", model, type(exc).__name__)
        response = client.generate(model=None, **kwargs)
        response.requested_model, response.fallback_reason = model, type(exc).__name__
        return response


def _was_truncated(response) -> bool:
    try:
        return response.choices[0].finish_reason == "length"
    except (AttributeError, IndexError):
        return False


@dataclass
class ChatResponse:
    """Response from a multi-turn chat call (tool-aware)."""
    content: Optional[str]          # text content when stop_reason == "end_turn"
    tool_calls: List[Dict[str, Any]]  # [{id, name, input}] when stop_reason == "tool_use"
    stop_reason: str                # "end_turn" | "tool_use" | "max_tokens" | "error"
    tokens_used: int
    model: str


@dataclass
class LLMUsageStats:
    """Cumulative usage statistics."""
    total_requests: int = 0
    total_tokens: int = 0
    total_cost_usd: float = 0.0
    total_latency_seconds: float = 0.0
    provider_stats: Dict[LLMProvider, Dict[str, Any]] = field(default_factory=dict)


class LLMClient:
    """
    Multi-provider LLM client with fallback support.

    Features:
    - Provider abstraction (OpenRouter, Bedrock, Anthropic, Azure, Vertex)
    - Automatic fallback on failure
    - Cost tracking
    - Performance metrics
    - Validation mode (LLM as Judge)

    Example:
        >>> client = LLMClient(primary_provider=LLMProvider.BEDROCK)
        >>> response = client.generate(
        ...     prompt="Analyze this architecture...",
        ...     system_message="You are a security expert..."
        ... )
        >>> print(response.content)
    """

    def __init__(
        self,
        primary_provider: Optional[LLMProvider] = None,
        fallback_providers: Optional[List[LLMProvider]] = None,
        verifier_provider: Optional[LLMProvider] = None,
        enable_cost_tracking: bool = True
    ):
        """
        Initialize LLM client with provider configuration.

        Args:
            primary_provider: Main provider (default: from env LLM_PROVIDER)
            fallback_providers: List of fallback providers
            verifier_provider: Provider for LLM as Judge validation
            enable_cost_tracking: Track token usage and cost
        """
        load_env()

        # Load primary provider from environment using helper
        if primary_provider is None:
            provider_str = get_llm_provider()  # Default: openrouter
            primary_provider = LLMProvider(provider_str)

        self.primary_provider = primary_provider
        self.primary_config = ProviderConfig.from_env(primary_provider)

        # Load fallback providers from environment
        if fallback_providers is None:
            import os
            fallback_str = os.getenv("LLM_FALLBACK_PROVIDERS", "")
            if fallback_str:
                # Use explicit fallback from env
                fallback_providers = [
                    LLMProvider(p.strip())
                    for p in fallback_str.split(",")
                    if p.strip()
                ]
            else:
                # No fallback configured
                fallback_providers = []

        self.fallback_providers = fallback_providers

        # Load configs for fallback providers (skip if no valid credentials)
        self.fallback_configs = {}
        for p in fallback_providers:
            try:
                config = ProviderConfig.from_env(p)
                if config.validate():
                    self.fallback_configs[p] = config
                else:
                    logger.warning(f"Fallback provider {p.value} has invalid configuration, skipping")
            except Exception as e:
                logger.warning(f"Failed to load fallback provider {p.value}: {e}")

        # Load verifier provider (for LLM as Judge) using helper
        if verifier_provider is None:
            verifier_str = get_llm_verifier_provider()
            if verifier_str:
                verifier_provider = LLMProvider(verifier_str)

        self.verifier_provider = verifier_provider
        self.verifier_config = (
            ProviderConfig.from_env(verifier_provider)
            if verifier_provider else None
        )

        # Validate configurations
        if not self.primary_config.validate():
            raise ValueError(
                f"Primary provider {primary_provider.value} not configured. "
                f"Check environment variables."
            )

        # Usage tracking
        self.enable_cost_tracking = enable_cost_tracking
        self.usage_stats = LLMUsageStats()

        # Log configuration
        configured_providers = [primary_provider.value]
        if self.fallback_configs:
            configured_providers.extend([p.value for p in self.fallback_configs.keys()])

        logger.info(f"LLMClient initialized: primary={primary_provider.value}, "
                   f"fallbacks={[p.value for p in fallback_providers]}, "
                   f"verifier={verifier_provider.value if verifier_provider else None}")
        logger.info(f"Configured providers: {configured_providers}")

    def generate(
        self,
        prompt: str,
        system_message: Optional[str] = None,
        temperature: Optional[float] = None,
        max_tokens: Optional[int] = None,
        provider: Optional[LLMProvider] = None,
        model: Optional[str] = None,
        quality: Literal["default", "high_quality", "fast"] = "default",
        **kwargs
    ) -> LLMResponse:
        """
        Generate LLM response with automatic provider fallback.

        Args:
            prompt: User prompt
            system_message: Optional system prompt
            temperature: Sampling temperature (0.0-1.0)
            max_tokens: Maximum tokens to generate
            provider: Override provider (default: use primary)
            model: Override model (default: provider's default model)
            quality: Model quality tier ("default", "high_quality", "fast")
            **kwargs: Additional args passed to LiteLLM

        Returns:
            LLMResponse with content and metadata

        Raises:
            RuntimeError: If all providers fail
        """
        # Apply config defaults when caller didn't specify
        if temperature is None or max_tokens is None:
            try:
                from chatbot.config import get_settings as _gs_llm
                _llm_cfg = _gs_llm().llm
                if temperature is None:
                    temperature = _llm_cfg.temperature
                if max_tokens is None:
                    max_tokens = _llm_cfg.max_tokens
            except Exception:
                if temperature is None:
                    temperature = 0.7
                if max_tokens is None:
                    max_tokens = 1000

        # Determine provider and config
        if provider is None:
            provider = self.primary_provider
            config = self.primary_config
        else:
            config = self._get_config(provider)

        effective_model = model or PROVIDER_MODELS.get(provider, {}).get(quality, "")
        # A Claude model that always thinks spends a short budget on thinking, so its floor applies to any call
        if max_tokens >= _FLOOR_APPLIES_FROM or _NO_SAMPLING.search(effective_model or ""):
            max_tokens = max(max_tokens, _output_floor(effective_model))

        # When the caller passes an explicit model whose prefix belongs to a different
        # provider (e.g. "gemini/..." while primary is hetzner), bypass the primary
        # provider config so its api_base/api_key don't leak into the call.
        # Prefix list is derived from PROVIDER_MANIFEST so adding a new provider here
        # only requires editing agentic/providers.py.
        from agentic.providers import PROVIDER_MANIFEST as _PM2, infer_provider_from_model
        _primary_prefix = _PM2.get(provider.value, {}).get("model_prefix", "")
        _foreign_prefixes = [
            m["model_prefix"] for m in _PM2.values()
            if m.get("model_prefix") and m["model_prefix"] != _primary_prefix
        ]
        if model and any(model.startswith(p) for p in _foreign_prefixes):
            # Load the correct provider config for this foreign model so its api_base/api_key
            # are used instead of the primary provider's (which would override LiteLLM routing).
            _foreign_prov_str = infer_provider_from_model(model)
            try:
                _foreign_lp = LLMProvider(_foreign_prov_str) if _foreign_prov_str else None
            except ValueError:
                _foreign_lp = None
            # Extra per-call kwargs — used to inject api_key for providers not in the enum
            _foreign_extra: dict = {}
            if _foreign_lp and _foreign_lp != provider:
                _foreign_config = ProviderConfig.from_env(_foreign_lp)
                _fm = _PM2.get(_foreign_lp.value, {})
                # Without its own key LiteLLM would send whatever key the process-global holds,
                # i.e. another provider's, to this endpoint. Bedrock (region_env) signs differently.
                if _fm.get('api_key_env') and not _fm.get('region_env') and not _foreign_config.api_key:
                    raise RuntimeError(f"No API key for {_foreign_lp.value}: set {_fm['api_key_env']}")
            elif _foreign_lp is None:
                # Provider not in LLMProvider enum (e.g. 'gemini') but in PROVIDER_MANIFEST.
                # litellm.api_key is a process-global; a previous Hetzner/OR call may have
                # set it. Pass api_key per-call so LiteLLM uses the correct key regardless.
                # Only inject if the key is non-empty — an empty string causes LiteLLM to
                # skip AI Studio and fall back to ambient GCP credentials (Vertex AI).
                from agentic.providers import resolve_api_key as _rak
                _resolved_key = _rak(_foreign_prov_str)
                if _resolved_key:
                    _foreign_extra["api_key"] = _resolved_key
                else:
                    litellm.api_key = None   # never hand this provider a key left by another one
                    import logging as _logging
                    _logging.getLogger(__name__).warning(
                        "No API key found for provider '%s' (model=%s). "
                        "LiteLLM may fall back to ambient GCP credentials (Vertex AI). "
                        "Set the %s env var to force AI Studio routing.",
                        _foreign_prov_str, model,
                        f"{_foreign_prov_str.upper()}_API_KEY",
                    )
                _foreign_config = ProviderConfig(provider=provider)
                _foreign_config.api_key = None   # do NOT overwrite litellm.api_key global
                _foreign_config.endpoint = None
                _foreign_config.extra_headers = None
            else:
                _foreign_config = ProviderConfig(provider=provider)
            start_time = time.time()
            _raw = self._call_litellm(messages=[
                *([{"role": "system", "content": system_message}] if system_message else []),
                {"role": "user", "content": prompt},
            ], model=model, config=_foreign_config,
               temperature=temperature, max_tokens=max_tokens, **_foreign_extra)
            latency = time.time() - start_time
            _refuse_check(_raw, model)
            _content = _raw.choices[0].message.content
            if _content is None:
                _msg = _raw.choices[0].message
                _content = getattr(_msg, 'reasoning_content', None) or getattr(_msg, 'reasoning', None) or ""
            _usage = _raw.usage if hasattr(_raw, 'usage') else None
            _tokens = _usage.total_tokens if _usage else 0
            _cost, _known = _model_cost(model, getattr(_usage, 'prompt_tokens', 0) or 0,
                                        getattr(_usage, 'completion_tokens', 0) or 0)
            return LLMResponse(
                content=_content,
                provider=provider,
                model=model,
                tokens_used=_tokens,
                prompt_tokens=getattr(_usage, 'prompt_tokens', 0) if _usage else 0,
                completion_tokens=getattr(_usage, 'completion_tokens', 0) if _usage else 0,
                cost_usd=_cost,
                cost_known=_known,
                latency_seconds=latency,
                truncated=_was_truncated(_raw),
                max_tokens=max_tokens,
                metadata={"response": _raw},
            )

        # Determine model(s) to try
        # Special case: OpenRouter free tier has model-level fallback
        if provider == LLMProvider.OPENROUTER and model is None:
            # Check if user configured custom models in .env
            import os
            custom_models = os.getenv("OPENROUTER_ACTIVE_MODELS", "")
            if custom_models:
                # User specified models: "model1:free,model2:free"
                models_to_try = [
                    f"openrouter/{m.strip()}"
                    for m in custom_models.split(",")
                    if m.strip()
                ]
            else:
                # Use default fallback chain
                models_to_try = OPENROUTER_FALLBACK_MODELS
        else:
            if model is None:
                model = PROVIDER_MODELS[provider][quality]
            models_to_try = [model]

        # Build messages
        messages = []
        if system_message:
            messages.append({"role": "system", "content": system_message})
        messages.append({"role": "user", "content": prompt})

        # Attempt generation with fallback (provider level)
        providers_to_try = [provider] + [
            p for p in self.fallback_providers if p != provider
        ]

        last_error = None
        for attempt_provider in providers_to_try:
            attempt_config = self._get_config(attempt_provider)

            # Primary provider: use the caller's model list.
            # Fallback providers: look up PROVIDER_MODELS (skip if not registered as active).
            if attempt_provider == provider:
                attempt_models = models_to_try
            elif attempt_provider in PROVIDER_MODELS:
                attempt_models = [PROVIDER_MODELS[attempt_provider][quality]]
            else:
                continue

            # Try each model for this provider
            for attempt_model in attempt_models:
                try:
                    logger.info(f"Attempting LLM call: provider={attempt_provider}, model={attempt_model}")

                    start_time = time.time()
                    response = self._call_litellm(
                        messages=messages,
                        model=attempt_model,
                        config=attempt_config,
                        temperature=temperature,
                        max_tokens=max_tokens,
                        **kwargs
                    )
                    latency = time.time() - start_time
                    _refuse_check(response, attempt_model)

                    # Extract response
                    content = response.choices[0].message.content

                    # Thinking models (Qwen3, DeepSeek-R1, etc.) put their answer in
                    # `reasoning_content` or `reasoning` when the response budget is
                    # exhausted before generating a content block. Fall back to those
                    # fields so the caller gets something useful instead of a hard error.
                    if content is None:
                        _msg = response.choices[0].message
                        content = (
                            getattr(_msg, 'reasoning_content', None)
                            or getattr(_msg, 'reasoning', None)
                        )
                    if content is None and _was_truncated(response):
                        content = ""   # the whole budget went on hidden reasoning: cut off, not broken
                    if content is None:
                        logger.warning(f"Model {attempt_model} returned None content, trying next...")
                        raise RuntimeError("LLM returned None content")

                    # Calculate cost
                    _usage = response.usage if hasattr(response, 'usage') else None
                    tokens_used       = _usage.total_tokens      if _usage else 0
                    prompt_tokens     = getattr(_usage, 'prompt_tokens',     0) if _usage else 0
                    completion_tokens = getattr(_usage, 'completion_tokens', 0) if _usage else 0
                    cost_usd, cost_known = _model_cost(attempt_model, prompt_tokens, completion_tokens)
                    if not cost_known:
                        cost_usd = self._calculate_cost(tokens_used, attempt_config)   # flat per-1k price, 0.0 when unset
                        cost_known = attempt_config.cost_per_1k_tokens is not None
                    _det = getattr(_usage, 'completion_tokens_details', None) if _usage else None
                    reasoning_tokens = int(getattr(_det, 'reasoning_tokens', 0) or 0) if _det else 0

                    # Track usage
                    if self.enable_cost_tracking:
                        self._track_usage(attempt_provider, tokens_used, cost_usd, latency)

                    logger.info(f"LLM call successful: {len(content)} chars, "
                              f"{tokens_used} tokens, ${cost_usd:.4f}, {latency:.2f}s")

                    # A model other than the one asked for answered: say so on the response
                    asked, why = "", ""
                    if attempt_provider != provider or attempt_model != models_to_try[0]:
                        asked = models_to_try[0]
                        names = [n for n in re.findall(r"\b\w+(?:Error|Exception|Timeout)\b", str(last_error))
                                 if n != "RuntimeError"]
                        why = names[0] if names else type(last_error).__name__
                        logger.warning("Asked for %s, answered by %s (%s)", asked, attempt_model, why)

                    return LLMResponse(
                        content=content,
                        requested_model=asked,
                        fallback_reason=why,
                        provider=attempt_provider,
                        model=attempt_model,
                        tokens_used=tokens_used,
                        prompt_tokens=prompt_tokens,
                        completion_tokens=completion_tokens,
                        cost_usd=cost_usd,
                        latency_seconds=latency,
                        reasoning_tokens=reasoning_tokens,
                        cost_known=cost_known,
                        truncated=_was_truncated(response),
                        max_tokens=max_tokens,
                        metadata={"response": response}
                    )

                except (RateLimitError, RuntimeError) as e:
                    logger.warning(f"Model {attempt_model} failed: {type(e).__name__}")
                    last_error = e
                    # Try next model in fallback chain
                    continue
                except Exception as e:
                    logger.error(f"Unexpected error with {attempt_model}: {type(e).__name__}: {e}")
                    last_error = e
                    continue

        # All providers and models failed
        raise RuntimeError(f"All LLM providers failed. Last error: {last_error}")

    def verify(
        self,
        analysis: str,
        architecture: str,
        verification_prompt: str,
        **kwargs
    ) -> LLMResponse:
        """
        Use LLM as Judge to verify analysis quality.

        Args:
            analysis: Generated threat analysis to verify
            architecture: Original architecture description
            verification_prompt: Prompt template for verification (use {architecture}, {analysis})
            **kwargs: Additional args for generate()

        Returns:
            LLMResponse with verification result

        Example:
            >>> analysis = "This architecture has 3 attack paths..."
            >>> result = client.verify(
            ...     analysis=analysis,
            ...     architecture=mermaid_diagram,
            ...     verification_prompt="Validate this: {analysis}"
            ... )
        """
        if self.verifier_provider is None:
            raise ValueError(
                "Verifier provider not configured. "
                "Set LLM_VERIFIER_PROVIDER in environment."
            )

        # Format verification prompt
        full_prompt = verification_prompt.format(
            architecture=architecture,
            analysis=analysis
        )

        system_message = """You are a security verification expert. Your role is to:
1. Validate threat analysis completeness
2. Check for logical inconsistencies
3. Identify missing attack paths
4. Verify MITRE technique mappings
5. Suggest improvements

Be critical but constructive."""

        return self.generate(
            prompt=full_prompt,
            system_message=system_message,
            provider=self.verifier_provider,
            quality="high_quality",  # Use best model for verification
            **kwargs
        )

    def chat(
        self,
        messages: List[Dict[str, Any]],
        model: Optional[str] = None,
        tools: Optional[List[Dict[str, Any]]] = None,
        max_tokens: int = 4096,
        temperature: float = 0.2,
    ) -> "ChatResponse":
        """
        Multi-turn chat call with optional tool_use support.

        Unlike generate(), accepts a full message list and returns a ChatResponse
        that exposes tool_calls when the model requests a tool, or content when
        it produces a final answer.  Used by ManagedAgent for its tool loop.

        Args:
            messages: Full conversation history in OpenAI message format.
            model:    Override model (defaults to primary provider's default).
            tools:    OpenAI-format tool schemas [{type, function: {name, description, parameters}}].
            max_tokens: Max completion tokens (default 4096).
            temperature: Sampling temperature (default 0.2 for agent reasoning).

        Returns:
            ChatResponse with content | tool_calls and stop_reason.
        """
        provider = self.primary_provider
        config = self._get_config(provider)
        if model is None:
            model = PROVIDER_MODELS[provider]["default"]

        extra: Dict[str, Any] = {}
        if tools:
            extra["tools"] = tools
            extra["tool_choice"] = "auto"

        start = time.time()
        try:
            raw = self._call_litellm(
                messages=messages,
                model=model,
                config=config,
                temperature=temperature,
                max_tokens=max_tokens,
                **extra,
            )
        except Exception as exc:
            logger.error("chat() call failed: %s", exc)
            return ChatResponse(
                content=None,
                tool_calls=[],
                stop_reason="error",
                tokens_used=0,
                model=model,
            )

        msg = raw.choices[0].message
        usage = raw.usage if hasattr(raw, "usage") else None
        tokens = usage.total_tokens if usage else 0
        finish = raw.choices[0].finish_reason or "end_turn"

        # Normalise finish_reason → stop_reason
        if finish in ("tool_calls", "tool_use"):
            stop_reason = "tool_use"
        elif finish in ("stop", "end_turn"):
            stop_reason = "end_turn"
        else:
            stop_reason = finish

        # Extract tool calls
        parsed_tool_calls: List[Dict[str, Any]] = []
        raw_tc = getattr(msg, "tool_calls", None)
        if raw_tc:
            import json as _json
            for tc in raw_tc:
                try:
                    inp = _json.loads(tc.function.arguments) if isinstance(tc.function.arguments, str) else tc.function.arguments
                except Exception:
                    inp = {}
                parsed_tool_calls.append({"id": tc.id, "name": tc.function.name, "input": inp})

        content = msg.content
        if content is None and not parsed_tool_calls:
            content = getattr(msg, "reasoning_content", None) or getattr(msg, "reasoning", None) or ""

        logger.info("chat() done: stop=%s tool_calls=%d tokens=%d latency=%.2fs",
                    stop_reason, len(parsed_tool_calls), tokens, time.time() - start)

        return ChatResponse(
            content=content,
            tool_calls=parsed_tool_calls,
            stop_reason=stop_reason,
            tokens_used=tokens,
            model=model,
        )

    def _get_config(self, provider: LLMProvider) -> ProviderConfig:
        """Get configuration for a provider."""
        if provider == self.primary_provider:
            return self.primary_config
        elif provider in self.fallback_configs:
            return self.fallback_configs[provider]
        else:
            # Dynamically load config
            return ProviderConfig.from_env(provider)

    def _call_litellm(
        self,
        messages: List[Dict[str, str]],
        model: str,
        config: ProviderConfig,
        **kwargs
    ):
        """Call LiteLLM. All provider-specific config read from the manifest —
        no elif chains. Adding a new provider only requires editing providers.py."""
        from agentic.providers import get_manifest

        if config.api_key:
            litellm.api_key = config.api_key
        elif "api_key" in kwargs:
            # Caller is injecting a per-call key (e.g. GEMINI_API_KEY for a provider not in the
            # LLMProvider enum). Clear the global so LiteLLM uses the per-call kwarg rather than
            # whatever a prior Hetzner/OR call left in the global.
            litellm.api_key = None

        m = get_manifest(config.provider.value) or {}
        extra_kwargs: dict = {}

        # Headers (e.g. OpenRouter HTTP-Referer)
        if config.extra_headers:
            extra_kwargs["extra_headers"] = config.extra_headers

        # Base URL override — applies when base_url_env is set or provider has a custom base_url
        if config.endpoint:
            extra_kwargs["api_base"] = config.endpoint

        # Region (AWS Bedrock)
        if config.region:
            extra_kwargs["aws_region_name"] = config.region
            # Bedrock bearer token passed as api_key kwarg (not litellm.api_key global)
            if config.api_key:
                extra_kwargs["api_key"] = config.api_key

        # Any extra static litellm kwargs declared in manifest
        extra_kwargs.update(m.get("litellm_kwargs", {}))

        from agentic.redact import redact_messages   # LG-4: a secret in a prompt must not go to an outside model
        messages = redact_messages(messages)
        from agentic.redact import redact_obj, enabled as _redact_on
        if _redact_on():   # other payload fields go out too (never api_key: it is the credential itself)
            for _k in ("tools", "functions", "response_format", "extra_body", "metadata", "tool_choice", "stop", "user", "prompt"):
                if _k in kwargs:
                    kwargs[_k], _ = redact_obj(kwargs[_k])

        if _NO_SAMPLING.search(model or ""):
            for _k in ("temperature", "top_p", "top_k"):
                kwargs.pop(_k, None)

        return litellm.completion(
            model=model,
            messages=messages,
            drop_params=True,
            **extra_kwargs,
            **kwargs
        )

    def _calculate_cost(self, tokens: int, config: ProviderConfig) -> float:
        """Calculate estimated cost in USD."""
        if config.cost_per_1k_tokens is None:
            return 0.0
        return (tokens / 1000) * config.cost_per_1k_tokens

    def _track_usage(
        self,
        provider: LLMProvider,
        tokens: int,
        cost: float,
        latency: float
    ):
        """Track usage statistics."""
        self.usage_stats.total_requests += 1
        self.usage_stats.total_tokens += tokens
        self.usage_stats.total_cost_usd += cost
        self.usage_stats.total_latency_seconds += latency

        if provider not in self.usage_stats.provider_stats:
            self.usage_stats.provider_stats[provider] = {
                "requests": 0,
                "tokens": 0,
                "cost_usd": 0.0,
                "latency_seconds": 0.0
            }

        stats = self.usage_stats.provider_stats[provider]
        stats["requests"] += 1
        stats["tokens"] += tokens
        stats["cost_usd"] += cost
        stats["latency_seconds"] += latency

    def get_usage_stats(self) -> LLMUsageStats:
        """Get cumulative usage statistics."""
        return self.usage_stats

    def reset_usage_stats(self):
        """Reset usage statistics."""
        self.usage_stats = LLMUsageStats()


# Singleton instance (for backward compatibility)
_default_client: Optional[LLMClient] = None

def get_client() -> LLMClient:
    """Get default LLM client instance."""
    global _default_client
    if _default_client is None:
        _default_client = LLMClient()
    return _default_client


# Backward-compatible functions (maintain existing API)
def generate_response(
    prompt: str,
    model: str = None,
    temperature: float = 0.7,
    max_tokens: int = 1000,
    **kwargs
) -> str:
    """
    Backward-compatible generate_response function.

    Legacy wrapper around LLMClient.generate().

    Args:
        prompt: Input prompt for the LLM
        model: Model identifier (optional, uses default)
        temperature: Sampling temperature (0.0-1.0)
        max_tokens: Maximum tokens to generate
        **kwargs: Additional arguments passed to LiteLLM

    Returns:
        Generated text response

    Example:
        >>> response = generate_response("Explain MITRE ATT&CK T1059.001")
    """
    client = get_client()
    response = client.generate(
        prompt=prompt,
        model=model,
        temperature=temperature,
        max_tokens=max_tokens,
        **kwargs
    )
    return response.content


def generate_response_with_system(
    prompt: str,
    system_message: str,
    model: str = None,
    temperature: float = 0.7,
    max_tokens: int = 1000,
    **kwargs
) -> str:
    """
    Backward-compatible generate_response_with_system function.

    Legacy wrapper around LLMClient.generate().

    Args:
        prompt: User prompt
        system_message: System prompt to guide LLM behavior
        model: Model identifier (optional, uses default)
        temperature: Sampling temperature (0.0-1.0)
        max_tokens: Maximum tokens to generate
        **kwargs: Additional arguments passed to LiteLLM

    Returns:
        Generated text response

    Example:
        >>> system = "You are a cybersecurity expert."
        >>> response = generate_response_with_system("Explain T1059.001", system)
    """
    client = get_client()
    response = client.generate(
        prompt=prompt,
        system_message=system_message,
        model=model,
        temperature=temperature,
        max_tokens=max_tokens,
        **kwargs
    )
    return response.content


def get_available_models() -> List[str]:
    """
    Get list of available LLM models.

    Returns:
        List of model identifiers from PROVIDER_MODELS
    """
    models = []
    for provider_models in PROVIDER_MODELS.values():
        if isinstance(provider_models, dict):
            models.extend(provider_models.values())
    return models
