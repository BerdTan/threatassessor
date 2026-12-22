"""
OpenRouter embeddings client with rate limiting.

Provides embedding generation using OpenRouter's free tier:
- Model: nvidia/llama-nemotron-embed-vl-1b-v2:free
- Dimensions: 2048
- Rate limit: 20 requests/minute (handled automatically)

Model and URL are read from settings.embedding so they can be changed
via user_config.json without touching this file.
"""

import os
import numpy as np
import requests
from typing import List, Union
import logging
from chatbot.modules.rate_limiter import rate_limited
from agentic.helper import get_openrouter_api_key

logger = logging.getLogger(__name__)


def _embedding_url() -> str:
    """Derive embeddings endpoint. Priority: OPENROUTER_BASE_URL env var → settings → default."""
    # Allow base URL override for LiteLLM proxy or custom endpoint
    base_override = os.getenv("OPENROUTER_BASE_URL")
    if base_override:
        return base_override.rstrip("/") + "/embeddings"
    try:
        from chatbot.config.settings import get_settings
        s = get_settings()
        provider_key = s.embedding.provider
        provider_cfg = s.providers.providers.get(provider_key)
        if provider_cfg and provider_cfg.base_url:
            base = provider_cfg.base_url.rstrip("/")
            return f"{base}/embeddings"
    except Exception:
        pass
    return "https://openrouter.ai/api/v1/embeddings"


def _default_embedding_model() -> str:
    # Priority: OPENROUTER_EMBED_MODEL env var → settings.embedding.model → hardcoded default.
    # The env var gives operators a single line to override without touching settings files.
    env_model = os.getenv("OPENROUTER_EMBED_MODEL")
    if env_model:
        return env_model
    try:
        from chatbot.config.settings import get_settings
        return get_settings().embedding.model
    except Exception:
        return "nvidia/llama-nemotron-embed-vl-1b-v2:free"


# Module-level constants preserved for any external callers that import them directly.
# Values reflect the live settings at import time; use the helper functions for
# runtime-accurate values inside this module.
EMBEDDING_URL = "https://openrouter.ai/api/v1/embeddings"
DEFAULT_EMBEDDING_MODEL = "nvidia/llama-nemotron-embed-vl-1b-v2:free"


@rate_limited(max_retries=3, base_delay=2.0)
def get_embedding(
    text: str,
    model: str = "",
) -> List[float]:
    """
    Get embedding vector for a single text using OpenRouter.

    Args:
        text: Input text to embed
        model: Embedding model name. Empty string = use settings.embedding.model.

    Returns:
        List of floats representing the embedding vector (2048 dimensions)

    Raises:
        RuntimeError: If API call fails after 3 retries
        ValueError: If API key is not configured

    Note:
        Rate limited to 20 requests/minute automatically via @rate_limited decorator
    """
    resolved_model = model or _default_embedding_model()
    endpoint = _embedding_url()

    api_key = get_openrouter_api_key()
    if not api_key:
        raise ValueError(
            "OPENROUTER_API_KEY not found in environment. "
            "Please add to .env file: OPENROUTER_API_KEY=your_key_here"
        )

    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
        "HTTP-Referer": "http://localhost:8000",  # Required by OpenRouter
        "X-Title": "MITRE-Chatbot"
    }

    from agentic.redact import redact_text   # LG-4 (review 2026-12-20): this call also leaves the machine
    text, _ = redact_text(text)
    payload = {
        "model": resolved_model,
        "input": text
    }

    try:
        response = requests.post(
            endpoint,
            headers=headers,
            json=payload,
            timeout=30
        )

        if response.status_code != 200:
            error_msg = f"OpenRouter API error: {response.status_code} - {response.text}"
            logger.error(error_msg)
            raise RuntimeError(error_msg)

        data = response.json()
        embedding = data["data"][0]["embedding"]

        logger.debug(f"Generated embedding with {len(embedding)} dimensions")
        return embedding

    except requests.exceptions.RequestException as e:
        error_msg = f"Request failed: {str(e)}"
        logger.error(error_msg)
        raise RuntimeError(error_msg)


def get_embeddings_batch(
    texts: List[str],
    model: str = "",
) -> List[List[float]]:
    """
    Get embeddings for multiple texts.

    Args:
        texts: List of input texts to embed
        model: Embedding model name (default: nvidia/llama-nemotron-embed-vl-1b-v2:free)

    Returns:
        List of embedding vectors, one per input text

    Note:
        Calls get_embedding() for each text sequentially.
        Rate limiting handled automatically (20 req/min).
        For 823 techniques: ~41 minutes with rate limiting.
    """
    embeddings = []
    total = len(texts)

    resolved_model = model or _default_embedding_model()
    logger.info(f"Generating embeddings for {total} texts using model '{resolved_model}'...")

    for i, text in enumerate(texts, 1):
        try:
            embedding = get_embedding(text, resolved_model)
            embeddings.append(embedding)

            if i % 10 == 0 or i == total:
                logger.info(f"Progress: {i}/{total} embeddings generated")

        except Exception as e:
            logger.error(f"Failed to embed text {i}/{total}: {str(e)}")
            # After 3 retries failed, log and continue
            embeddings.append([])  # Empty embedding for failed texts

    return embeddings


def cosine_similarity(emb1: List[float], emb2: List[float]) -> float:
    """
    Calculate cosine similarity between two embedding vectors.

    Args:
        emb1: First embedding vector
        emb2: Second embedding vector

    Returns:
        Similarity score between -1 and 1 (higher = more similar)
        Returns 0.0 if either embedding is empty

    Formula:
        similarity = (A · B) / (||A|| * ||B||)
    """
    if not emb1 or not emb2:
        return 0.0

    # Convert to numpy arrays for efficient computation
    a = np.array(emb1)
    b = np.array(emb2)

    # Cosine similarity formula
    dot_product = np.dot(a, b)
    norm_a = np.linalg.norm(a)
    norm_b = np.linalg.norm(b)

    if norm_a == 0 or norm_b == 0:
        return 0.0

    return float(dot_product / (norm_a * norm_b))
