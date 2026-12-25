"""
Base Agent for MITRE Threat Modeling System

Provides abstract base class for all agents (critics, analysts, orchestrators).

Design Philosophy:
- Unified interface: All agents implement execute()
- Pluggable: Orchestrator discovers agents dynamically
- Testable: Mock execute() for unit tests
- Extensible: Easy to add new agent types

VERSION: 1.0 - Initial implementation for agent refactoring
"""

import json
import logging
import time
from abc import ABC, abstractmethod
from typing import Dict, List, Any, Optional

from agentic.llm_client import LLMClient

logger = logging.getLogger(__name__)


class AgentResult:
    """Base result class for agent outputs."""

    def __init__(self, agent_name: str, data: Dict):
        self.agent_name = agent_name
        self.data = data

    def to_dict(self) -> Dict:
        """Convert result to dictionary."""
        return {
            "agent": self.agent_name,
            **self.data
        }


class BaseAgent(ABC):
    """
    Abstract base class for all agents.

    All agents (CriticAgent, AnalystAgent, OrchestratorAgent) inherit from this.

    Provides:
    - Unified interface: execute()
    - Shared LLM client
    - Common parsing/validation methods
    - Capability discovery
    """

    def __init__(self, role: str, model: Optional[str] = None):
        """
        Initialize agent.

        Args:
            role: Agent role (e.g., "Architect", "Tester", "Red Teamer")
            model: Optional model override (uses .env if None)
        """
        self.role = role
        self.model = model
        self.llm_client = LLMClient()

        logger.info(f"Initialized {role} agent (model={model or 'default'})")

    @abstractmethod
    def execute(self, context: Dict) -> AgentResult:
        """
        Execute agent's primary task.

        Args:
            context: Task context (ground truth, previous results, etc.)

        Returns:
            AgentResult with agent's output
        """
        pass

    @abstractmethod
    def get_capabilities(self) -> List[str]:
        """
        Return agent capabilities for dynamic discovery.

        Examples:
        - ["critique", "score", "identify_gaps"] for CriticAgent
        - ["analyze", "generate_threats"] for AnalystAgent
        - ["orchestrate", "aggregate"] for OrchestratorAgent

        Returns:
            List of capability strings
        """
        pass

    # Largest budget a cut-off answer is retried with
    _MAX_OUTPUT_TOKENS = 32000

    # time.monotonic() by which a critic with a wall-clock cap must have finished; None = no cap
    deadline: Optional[float] = None

    def _generate_complete(self, **kwargs):
        """llm_client.generate(), retried once with double the budget if the answer was cut off.

        Spends more only when needed. The returned response carries the usage and count of both calls.
        No retry when it is unlikely to finish before the deadline, and a retry that raises leaves the
        first (cut-off) response to be marked as failed rather than failing the whole review.
        """
        started = time.monotonic()
        first = self.llm_client.generate(**kwargs)
        if getattr(first, "truncated", False) is not True:
            return first
        budget = min(2 * (first.max_tokens or kwargs["max_tokens"]), self._MAX_OUTPUT_TOKENS)
        if budget <= (first.max_tokens or kwargs["max_tokens"]):
            return first
        spent = time.monotonic() - started
        # A full answer has measured 1.3 to 1.5 times the budget that cut it off
        if self.deadline is not None and time.monotonic() + 1.5 * spent > self.deadline:
            logger.warning("%s: answer cut off after %.0fs; no time left to retry", self.role, spent)
            return first
        logger.warning("%s: answer cut off at %s tokens; retrying once with %s", self.role, first.max_tokens, budget)
        try:
            second = self.llm_client.generate(**{**kwargs, "max_tokens": budget})
        except Exception as exc:
            logger.warning("%s: retry failed (%s); keeping the cut-off answer", self.role, type(exc).__name__)
            first.calls = 2
            return first
        for field in ("tokens_used", "prompt_tokens", "completion_tokens", "cost_usd", "latency_seconds"):
            setattr(second, field, (getattr(second, field, 0) or 0) + (getattr(first, field, 0) or 0))
        second.calls = 2
        return second

    @staticmethod
    def _failure_of(response: Any, data: Dict) -> str:
        """Why an answer gave no verdict."""
        if getattr(response, "truncated", False) is True:
            return "answer cut off at the token limit"
        return "answer had no score" if data else "answer was not readable JSON"

    def _parse_llm_response(self, response: Any) -> Dict:
        """
        Parse LLM response into structured data.

        Handles:
        - Markdown code blocks (```json...```)
        - Raw JSON
        - Text responses

        Args:
            response: LLM response (LiteLLM response object or dict)

        Returns:
            Parsed dictionary (empty dict if parsing fails)
        """
        # A cut-off answer can still contain a complete inner object; never read that as the answer
        if getattr(response, "truncated", False) is True:
            logger.warning(f"{self.role}: answer was cut off at the token limit; not using it")
            return {}

        try:
            # Extract content from response
            if hasattr(response, 'content'):
                content = response.content
                logger.debug(f"{self.role}: Extracted content from response.content (length: {len(content)})")
            elif isinstance(response, dict):
                content = response.get('content', str(response))
                logger.debug(f"{self.role}: Extracted content from dict (length: {len(content)})")
            else:
                content = str(response)
                logger.debug(f"{self.role}: Converted response to string (length: {len(content)})")

            # Find and parse JSON block. Try strategies in order; fall through on parse failure.
            # Thinking models (e.g. Qwen3) prepend reasoning prose that may contain backticks
            # or stray braces — so code-block detection is tried first but is not authoritative.
            parsed = None

            if '```json' in content:
                try:
                    json_str = content.split('```json')[1].split('```')[0].strip()
                    parsed = json.loads(json_str)
                    logger.debug(f"{self.role}: Parsed via ```json block")
                except (json.JSONDecodeError, ValueError):
                    pass  # fall through to raw scan

            if parsed is None and '```' in content and '{' in content:
                parts = content.split('```')
                for part in parts:
                    if '{' in part and '}' in part:
                        try:
                            parsed = json.loads(part.strip())
                            logger.debug(f"{self.role}: Parsed via generic ``` block")
                            break
                        except (json.JSONDecodeError, ValueError):
                            continue

            if parsed is None and '{' in content and '}' in content:
                # Scan all '{' positions left-to-right against the last '}' (outermost end).
                # Thinking-model preambles may contain stray '{' before the actual JSON object;
                # those candidates fail to parse and we advance to the next '{' until we hit
                # the real JSON start. Left-to-right preserves the outermost-object preference
                # (a nested '{' parsed right-to-left would miss surrounding structure).
                end = content.rindex('}') + 1
                for start in (i for i, c in enumerate(content[:end]) if c == '{'):
                    try:
                        parsed = json.loads(content[start:end])
                        logger.debug(f"{self.role}: Parsed raw JSON at offset {start}")
                        break
                    except (json.JSONDecodeError, ValueError):
                        continue

            if parsed is None:
                logger.warning(f"{self.role}: No valid JSON found in response")
                return {}

            logger.info(f"{self.role}: Successfully parsed JSON with keys: {list(parsed.keys())}")
            return parsed

        except Exception as e:
            logger.error(f"{self.role}: Failed to parse LLM response: {e}")
            if hasattr(response, 'content') and response.content:
                logger.warning(f"{self.role}: Response preview (first 800 chars): {response.content[:800]}")
            return {}

    def _validate_dict_fields(self, data: Dict, required_fields: List[str]) -> bool:
        """
        Validate dictionary contains required fields.

        Args:
            data: Dictionary to validate
            required_fields: List of required field names

        Returns:
            True if all fields present, False otherwise
        """
        missing = [field for field in required_fields if field not in data]
        if missing:
            logger.warning(f"{self.role}: Missing required fields: {missing}")
            return False
        return True

    def _validate_score_range(self, score: int, min_val: int = 0, max_val: int = 100) -> bool:
        """
        Validate score is within valid range.

        Args:
            score: Score to validate
            min_val: Minimum valid score (default: 0)
            max_val: Maximum valid score (default: 100)

        Returns:
            True if score in range, False otherwise
        """
        if not (min_val <= score <= max_val):
            logger.warning(f"{self.role}: Invalid score: {score} (expected {min_val}-{max_val})")
            return False
        return True


# For backward compatibility, re-export from agent_framework if needed
__all__ = ['BaseAgent', 'AgentResult']
