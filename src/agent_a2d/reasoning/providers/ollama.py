"""Offline Local LLM provider adapter using Ollama's stateless /api/chat API.

Tuned for CPU execution (e.g., AMD Ryzen 5 7520U, 13.8 GB usable RAM) with
short keep_alive, disabled thinking overhead, deterministic sampling options,
and strictly stateless per-call message assembly.
"""

import json
import logging
import os
import re
from typing import Any, Dict, List, Mapping, Optional

import httpx

from agent_a2d.core.types import ToolCall
from agent_a2d.reasoning.providers.base import LLMProviderAdapter

logger = logging.getLogger(__name__)

DEFAULT_OLLAMA_BASE_URL = "http://127.0.0.1:11434"
DEFAULT_OLLAMA_MODEL = "llama3.2:3b"
DEFAULT_DISCOVERY_TIMEOUT_SECONDS = 5.0
DEFAULT_CHAT_TIMEOUT_SECONDS = 120.0
DEFAULT_NUM_CTX = 2048
DEFAULT_NUM_PREDICT_TEXT = 192
DEFAULT_NUM_PREDICT_TOOL = 640
OLLAMA_MODEL_NAME_PATTERN = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,127}$")

# Ordered by CPU responsiveness & reliability: fast non-thinking 3B first, then Qwen3/Gemma4
CPU_FRIENDLY_MODELS: tuple[str, ...] = (
    "llama3.2:3b",
    "qwen3:4b",
    "gemma4:e2b",
)

CPU_FRIENDLY_PREFIXES: tuple[str, ...] = (
    "llama3.2:3b",
    "qwen3:4b",
    "gemma4:e2b",
    "qwen2.5:3b",
    "llama3.2:1b",
    "phi3:mini",
)


class OllamaProviderError(RuntimeError):
    """Base error for Ollama provider failures."""


class OllamaUnavailableError(OllamaProviderError):
    """Raised when the Ollama daemon is offline or unreachable."""


class OllamaTimeoutError(OllamaProviderError):
    """Raised when an Ollama /api/chat request times out."""


class OllamaModelNotFoundError(OllamaProviderError):
    """Raised when Ollama is online, but the requested model is not installed."""


class OllamaMalformedResponseError(OllamaProviderError):
    """Raised when Ollama returns a malformed or non-conforming JSON response."""


class OllamaInvalidModelError(ValueError):
    """Raised when an Ollama model identifier fails validation."""


def is_valid_ollama_model_name(model_name: str) -> bool:
    """Validate Ollama model identifier characters and bounds."""
    return bool(OLLAMA_MODEL_NAME_PATTERN.fullmatch((model_name or "").strip()))


def get_ollama_num_ctx(num_ctx: Optional[int] = None) -> int:
    """Resolve CPU-safe context window size."""
    if num_ctx is not None:
        return max(256, int(num_ctx))
    raw = os.environ.get("OLLAMA_NUM_CTX")
    return max(256, int(raw)) if raw else DEFAULT_NUM_CTX


def get_ollama_num_predict(num_predict: Optional[int] = None, *, has_tools: bool = False) -> int:
    """Resolve output token cap to prevent runaway CPU generation timeouts."""
    if num_predict is not None:
        return max(32, int(num_predict))
    raw = os.environ.get("OLLAMA_NUM_PREDICT")
    if raw:
        return max(32, int(raw))
    return DEFAULT_NUM_PREDICT_TOOL if has_tools else DEFAULT_NUM_PREDICT_TEXT


def get_ollama_base_url(base_url: Optional[str] = None) -> str:
    """Resolve and normalize the Ollama base URL from argument or environment."""
    resolved = base_url or os.environ.get("OLLAMA_BASE_URL", DEFAULT_OLLAMA_BASE_URL)
    return resolved.strip().rstrip("/")


def is_hosted_ollama_disabled(base_url: Optional[str] = None) -> bool:
    """Return True when running in a hosted cloud environment without an external Ollama host.

    Prevents public Render / Cloud Run deployments from probing container localhost
    or attempting to contact a developer's local machine.
    """
    is_hosted = bool(
        os.environ.get("RENDER")
        or os.environ.get("RENDER_SERVICE_ID")
        or os.environ.get("K_SERVICE")
        or os.environ.get("AGENTA2D_DISABLE_LOCAL_OLLAMA", "").lower() == "true"
    )
    if not is_hosted:
        return False
    resolved = (base_url if base_url is not None else os.environ.get("OLLAMA_BASE_URL", "")).strip().lower()
    if not resolved:
        return True
    return "127.0.0.1" in resolved or "localhost" in resolved or "[::1]" in resolved


def get_ollama_discovery_timeout_seconds(timeout: Optional[float] = None) -> float:
    """Resolve the /api/tags health/model discovery timeout (default ~5s)."""
    if timeout is not None:
        return float(timeout)
    raw = os.environ.get("OLLAMA_DISCOVERY_TIMEOUT_SECONDS")
    return float(raw) if raw else DEFAULT_DISCOVERY_TIMEOUT_SECONDS


def get_ollama_chat_timeout_seconds(timeout: Optional[float] = None) -> float:
    """Resolve the /api/chat inference timeout for CPU-based models (default 120s)."""
    if timeout is not None:
        return float(timeout)
    raw = os.environ.get("OLLAMA_TIMEOUT_SECONDS")
    return float(raw) if raw else DEFAULT_CHAT_TIMEOUT_SECONDS


def is_cpu_friendly_model(model_name: str) -> bool:
    """Return True if model_name matches a known CPU-friendly local profile."""
    normalized = (model_name or "").strip().lower()
    return any(
        normalized == prefix or normalized.startswith(prefix + "-")
        for prefix in CPU_FRIENDLY_PREFIXES
    )


def discover_local_models(
    base_url: Optional[str] = None,
    timeout: Optional[float] = None,
) -> Dict[str, Any]:
    """Query Ollama /api/tags with a dedicated ~5s connection timeout.

    Never uses the inference timeout for health checks, and never raises on
    connection/timeout failures; returns an honest status payload distinguishing
    connection refused, connection timeout, online with no models, and ready.
    """
    resolved_url = get_ollama_base_url(base_url)
    resolved_timeout = get_ollama_discovery_timeout_seconds(timeout)
    inference_timeout = get_ollama_chat_timeout_seconds(None)

    if is_hosted_ollama_disabled(base_url):
        return {
            "available": False,
            "base_url": None,
            "status": "hosted_disabled",
            "error_type": "hosted_disabled",
            "error_detail": "Local Ollama probing is disabled in hosted deployment mode.",
            "connection_timeout_seconds": resolved_timeout,
            "inference_timeout_seconds": inference_timeout,
            "message": (
                "Local AI (Ollama) is disabled in this hosted deployment. "
                "Research Mode remains fully operational."
            ),
            "models": [],
            "recommended_models": list(CPU_FRIENDLY_MODELS),
            "default_model": None,
        }

    tags_endpoint = f"{resolved_url}/api/tags"

    try:
        with httpx.Client(timeout=resolved_timeout) as client:
            resp = client.get(tags_endpoint)
            resp.raise_for_status()
            payload = resp.json()
    except httpx.TimeoutException as exc:
        return {
            "available": False,
            "base_url": resolved_url,
            "status": "timeout",
            "error_type": "connection_timeout",
            "error_detail": str(exc) or f"Timed out after {resolved_timeout:.1f}s",
            "connection_timeout_seconds": resolved_timeout,
            "inference_timeout_seconds": inference_timeout,
            "message": (
                f"Ollama connection check timed out after {resolved_timeout:.1f}s at {resolved_url}. "
                "Start Ollama locally or continue using Research Mode."
            ),
            "models": [],
            "recommended_models": list(CPU_FRIENDLY_MODELS),
            "default_model": None,
        }
    except httpx.ConnectError as exc:
        return {
            "available": False,
            "base_url": resolved_url,
            "status": "offline",
            "error_type": "connection_refused",
            "error_detail": str(exc) or "Connection refused",
            "connection_timeout_seconds": resolved_timeout,
            "inference_timeout_seconds": inference_timeout,
            "message": (
                f"Ollama is offline or unreachable at {resolved_url}. "
                "Research Mode remains fully operational."
            ),
            "models": [],
            "recommended_models": list(CPU_FRIENDLY_MODELS),
            "default_model": None,
        }
    except (httpx.HTTPError, ValueError) as exc:
        return {
            "available": False,
            "base_url": resolved_url,
            "status": "error",
            "error_type": "http_error",
            "error_detail": str(exc),
            "connection_timeout_seconds": resolved_timeout,
            "inference_timeout_seconds": inference_timeout,
            "message": f"Failed to query Ollama models at {resolved_url}: {exc}",
            "models": [],
            "recommended_models": list(CPU_FRIENDLY_MODELS),
            "default_model": None,
        }

    if not isinstance(payload, dict) or not isinstance(payload.get("models"), list):
        return {
            "available": False,
            "base_url": resolved_url,
            "status": "error",
            "error_type": "malformed_response",
            "error_detail": "Ollama /api/tags returned malformed JSON structure.",
            "connection_timeout_seconds": resolved_timeout,
            "inference_timeout_seconds": inference_timeout,
            "message": f"Ollama returned a malformed model list from {resolved_url}/api/tags.",
            "models": [],
            "recommended_models": list(CPU_FRIENDLY_MODELS),
            "default_model": None,
        }

    raw_models = payload.get("models") or []
    models: List[Dict[str, Any]] = []
    for item in raw_models:
        name = str(item.get("name") or item.get("model") or "").strip()
        if not name:
            continue
        size_bytes = item.get("size")
        size_gb = round(size_bytes / (1024 ** 3), 2) if isinstance(size_bytes, (int, float)) else None
        recommended = name.lower() in CPU_FRIENDLY_MODELS or is_cpu_friendly_model(name)
        models.append(
            {
                "name": name,
                "size_gb": size_gb,
                "cpu_friendly": recommended,
                "recommended": recommended,
                "badge": "CPU Recommended" if recommended else None,
            }
        )

    # Sort recommended CPU-friendly models first while preserving readable order
    models.sort(key=lambda m: (not m["recommended"], m["name"]))

    default_model = None
    for preferred in CPU_FRIENDLY_MODELS:
        match = next((m["name"] for m in models if m["name"].lower() == preferred), None)
        if match:
            default_model = match
            break
    if not default_model and models:
        default_model = models[0]["name"]

    if models:
        status_msg = f"Ollama online ({len(models)} local model(s) ready)."
    else:
        status_msg = (
            f"Ollama is online at {resolved_url}, but no models are installed. "
            "Pull a CPU-friendly model such as qwen3:4b, llama3.2:3b, or gemma4:e2b."
        )

    return {
        "available": True,
        "base_url": resolved_url,
        "status": "online" if models else "no_models",
        "error_type": None,
        "error_detail": None,
        "connection_timeout_seconds": resolved_timeout,
        "inference_timeout_seconds": inference_timeout,
        "message": status_msg,
        "models": models,
        "recommended_models": list(CPU_FRIENDLY_MODELS),
        "default_model": default_model,
    }


def _extract_json_tool_call(text: str, available_tools: Mapping[str, Any]) -> Optional[ToolCall]:
    """Safely extract the first valid registered JSON ToolCall object without executing anything."""
    if not text:
        return None

    candidates: List[Any] = []
    # 1. Explicit <tool_call>...</tool_call> or fenced JSON blocks first
    xml_blocks = re.findall(r"<tool_call>\s*(\{.*?\})\s*</tool_call>", text, flags=re.DOTALL)
    fenced = re.findall(r"```(?:json)?\s*(\{.*?\})\s*```", text, flags=re.DOTALL)
    for snippet in [*xml_blocks, *fenced]:
        try:
            candidates.append(json.loads(snippet))
        except (ValueError, TypeError):
            continue

    # 2. Balanced JSON object scan via raw_decode (handles prose containing multiple braces)
    decoder = json.JSONDecoder()
    idx = 0
    while idx < len(text):
        brace_pos = text.find("{", idx)
        if brace_pos == -1:
            break
        try:
            parsed_obj, end_pos = decoder.raw_decode(text, brace_pos)
            candidates.append(parsed_obj)
            idx = max(brace_pos + 1, end_pos)
        except ValueError:
            idx = brace_pos + 1

    # Inspect candidates (prefer last valid registered match if prose discussed drafts first)
    for parsed in reversed(candidates):
        if not isinstance(parsed, dict):
            continue
        action = parsed.get("name") or parsed.get("action")
        args = parsed.get("arguments") or parsed.get("args") or {}
        if isinstance(args, str):
            try:
                args = json.loads(args)
            except ValueError:
                args = {}
        if isinstance(action, str) and action in available_tools and isinstance(args, dict):
            return ToolCall(action=action, arguments=args)

    return None


class OllamaProviderAdapter(LLMProviderAdapter):
    """Stateless Ollama /api/chat adapter returning unexecuted ToolCall candidates."""

    supports_system_prompt = True

    def __init__(
        self,
        model_name: Optional[str] = None,
        base_url: Optional[str] = None,
        temperature: float = 0.0,
        seed: int = 42,
        num_ctx: Optional[int] = None,
        num_predict: Optional[int] = None,
        keep_alive: str = "2m",
        timeout: Optional[float] = None,
        system_prompt: Optional[str] = None,
    ) -> None:
        self.base_url = get_ollama_base_url(base_url)
        resolved_model = (model_name or os.environ.get("OLLAMA_MODEL") or DEFAULT_OLLAMA_MODEL).strip()
        if not is_valid_ollama_model_name(resolved_model):
            raise OllamaInvalidModelError(f"Invalid Ollama model identifier: '{resolved_model}'.")
        self.model_name = resolved_model
        self.temperature = temperature
        self.seed = seed
        self.num_ctx = get_ollama_num_ctx(num_ctx)
        self.num_predict = num_predict
        self.keep_alive = keep_alive
        self.timeout = get_ollama_chat_timeout_seconds(timeout)
        self.system_prompt = system_prompt.strip() if system_prompt and system_prompt.strip() else None

        self.last_api_attempts = 0
        self.last_latency = 0.0

    def _build_messages(self, prompt: str) -> List[Dict[str, str]]:
        messages: List[Dict[str, str]] = []
        if self.system_prompt:
            messages.append({"role": "system", "content": self.system_prompt})
        messages.append({"role": "user", "content": prompt})
        return messages

    def _build_chat_payload(
        self,
        prompt: str,
        tools: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        has_tools = bool(tools)
        payload: Dict[str, Any] = {
            "model": self.model_name,
            "messages": self._build_messages(prompt),
            "stream": False,
            "keep_alive": self.keep_alive,
            "options": {
                "temperature": self.temperature,
                "seed": self.seed,
                "num_ctx": self.num_ctx,
                "num_predict": get_ollama_num_predict(self.num_predict, has_tools=has_tools),
            },
        }
        # Only suppress thinking on pure-text generation; reasoning models like qwen3
        # require native thinking separation when emitting structured tool_calls.
        if not has_tools:
            payload["think"] = False
        if tools:
            payload["tools"] = tools
        return payload

    def _post_chat(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        if is_hosted_ollama_disabled(self.base_url):
            raise OllamaUnavailableError(
                "Local AI (Ollama) is unavailable in this hosted deployment. Use Research Mode."
            )
        endpoint = f"{self.base_url}/api/chat"
        self.last_api_attempts = 1
        try:
            with httpx.Client(timeout=self.timeout) as client:
                resp = client.post(endpoint, json=payload)
                if resp.status_code == 404:
                    raise OllamaModelNotFoundError(
                        f"Ollama is online at {self.base_url}, but model '{self.model_name}' is not installed."
                    )
                if resp.status_code >= 400:
                    detail = resp.text[:300]
                    raise OllamaProviderError(
                        f"Ollama returned HTTP {resp.status_code} for model '{self.model_name}': {detail}"
                    )
                try:
                    data = resp.json()
                except ValueError as exc:
                    raise OllamaMalformedResponseError(
                        f"Ollama returned non-JSON response for model '{self.model_name}'."
                    ) from exc
                if not isinstance(data, dict) or not isinstance(data.get("message"), dict):
                    raise OllamaMalformedResponseError(
                        f"Ollama returned an unexpected /api/chat schema for model '{self.model_name}'."
                    )
                return data
        except httpx.TimeoutException as exc:
            raise OllamaTimeoutError(
                f"Ollama request timed out after {self.timeout:.0f}s for model '{self.model_name}'."
            ) from exc
        except httpx.ConnectError as exc:
            raise OllamaUnavailableError(
                f"Ollama server is offline or unreachable at {self.base_url}."
            ) from exc
        except OllamaProviderError:
            raise
        except httpx.HTTPError as exc:
            raise OllamaProviderError(f"Ollama communication error: {exc}") from exc

    def generate_text(self, prompt: str) -> str:
        """Execute a stateless /api/chat call for memory summarization or text generation."""
        payload = self._build_chat_payload(prompt)
        data = self._post_chat(payload)
        message = data.get("message")
        if not isinstance(message, dict) or "content" not in message:
            raise OllamaMalformedResponseError(
                f"Ollama /api/chat response missing 'message.content' for model '{self.model_name}'."
            )
        content = message.get("content")
        if content is None:
            content = ""
        if not isinstance(content, str):
            raise OllamaMalformedResponseError(
                f"Ollama 'message.content' must be a string for model '{self.model_name}'."
            )
        if not content.strip() and isinstance(message.get("thinking"), str) and message["thinking"].strip():
            return message["thinking"].strip()
        return content

    def call_tool(self, prompt: str, available_tools: Mapping[str, Any]) -> ToolCall:
        """Execute a stateless /api/chat call and return an unexecuted ToolCall candidate."""
        ollama_tools = []
        for tool_name, schema in available_tools.items():
            ollama_tools.append(
                {
                    "type": "function",
                    "function": {
                        "name": tool_name,
                        "description": schema.get("description", ""),
                        "parameters": schema.get(
                            "parameters",
                            {"type": "object", "properties": {}},
                        ),
                    },
                }
            )

        payload = self._build_chat_payload(prompt, tools=ollama_tools)
        data = self._post_chat(payload)
        message = data.get("message")
        if not isinstance(message, dict):
            raise OllamaMalformedResponseError(
                f"Ollama /api/chat response missing 'message' object for model '{self.model_name}'."
            )

        raw_tool_calls = message.get("tool_calls")
        if raw_tool_calls is not None and not isinstance(raw_tool_calls, list):
            raise OllamaMalformedResponseError(
                f"Ollama 'message.tool_calls' must be a list for model '{self.model_name}'."
            )

        tool_calls = raw_tool_calls or []
        if tool_calls:
            first = tool_calls[0]
            if not isinstance(first, dict) or not isinstance(first.get("function"), dict):
                raise OllamaMalformedResponseError(
                    f"Ollama tool_calls entry has invalid format for model '{self.model_name}'."
                )
            func = first["function"]
            action = func.get("name")
            raw_args = func.get("arguments") or {}
            if isinstance(raw_args, str):
                try:
                    raw_args = json.loads(raw_args)
                except ValueError:
                    raw_args = {}
            if isinstance(action, str) and action in available_tools and isinstance(raw_args, dict):
                return ToolCall(action=action, arguments=raw_args)

        raw_content = message.get("content")
        if raw_content is not None and not isinstance(raw_content, str):
            raise OllamaMalformedResponseError(
                f"Ollama 'message.content' must be a string for model '{self.model_name}'."
            )
        if not tool_calls and "content" not in message and "thinking" not in message:
            raise OllamaMalformedResponseError(
                f"Ollama /api/chat response contained neither tool_calls nor content for '{self.model_name}'."
            )

        content = str(raw_content or "")
        extracted = _extract_json_tool_call(content, available_tools)
        if extracted is not None:
            return extracted

        return ToolCall(action="fallback_no_tool", arguments={"text": content})
