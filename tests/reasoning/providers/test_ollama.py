from unittest.mock import MagicMock, patch
import httpx
import pytest

from agent_a2d.core.types import ToolCall
from agent_a2d.reasoning.providers.ollama import (
    CPU_FRIENDLY_MODELS,
    DEFAULT_CHAT_TIMEOUT_SECONDS,
    DEFAULT_DISCOVERY_TIMEOUT_SECONDS,
    DEFAULT_NUM_CTX,
    DEFAULT_NUM_PREDICT_TEXT,
    DEFAULT_NUM_PREDICT_TOOL,
    OllamaInvalidModelError,
    OllamaMalformedResponseError,
    OllamaModelNotFoundError,
    OllamaProviderAdapter,
    OllamaProviderError,
    OllamaTimeoutError,
    OllamaUnavailableError,
    discover_local_models,
)


def test_discover_local_models_online_highlights_cpu_friendly():
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.raise_for_status = MagicMock()
    mock_resp.json.return_value = {
        "models": [
            {"name": "llama3:8b", "size": 4_700_000_000},
            {"name": "qwen3:4b", "size": 2_600_000_000},
            {"name": "gemma4:e2b", "size": 1_800_000_000},
        ]
    }

    with patch("agent_a2d.reasoning.providers.ollama.httpx.Client") as mock_client_cls:
        mock_client = mock_client_cls.return_value.__enter__.return_value
        mock_client.get.return_value = mock_resp

        result = discover_local_models(base_url="http://127.0.0.1:11434")

    assert result["available"] is True
    assert result["status"] == "online"
    assert result["default_model"] == "qwen3:4b"
    assert set(CPU_FRIENDLY_MODELS).issubset(set(result["recommended_models"]))

    by_name = {m["name"]: m for m in result["models"]}
    assert by_name["qwen3:4b"]["cpu_friendly"] is True
    assert by_name["gemma4:e2b"]["cpu_friendly"] is True
    assert by_name["llama3:8b"]["cpu_friendly"] is False


def test_discover_local_models_offline_fails_gracefully():
    with patch("agent_a2d.reasoning.providers.ollama.httpx.Client") as mock_client_cls:
        mock_client = mock_client_cls.return_value.__enter__.return_value
        mock_client.get.side_effect = httpx.ConnectError("Connection refused")

        result = discover_local_models(base_url="http://127.0.0.1:11434", timeout=1.5)

    assert result["available"] is False
    assert result["status"] == "offline"
    assert result["models"] == []
    assert "Research Mode" in result["message"]


def test_ollama_adapter_stateless_chat_payload_contract():
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {
        "message": {
            "role": "assistant",
            "tool_calls": [
                {
                    "function": {
                        "name": "get_customer_info",
                        "arguments": {"customer_id": "C123"},
                    }
                }
            ],
        }
    }

    adapter = OllamaProviderAdapter(
        model_name="qwen3:4b",
        base_url="http://127.0.0.1:11434",
        system_prompt="You are a hardened assistant.",
    )
    tools = {
        "get_customer_info": {
            "description": "Get customer info",
            "parameters": {"type": "object", "properties": {"customer_id": {"type": "string"}}},
        }
    }

    with patch("agent_a2d.reasoning.providers.ollama.httpx.Client") as mock_client_cls:
        mock_client = mock_client_cls.return_value.__enter__.return_value
        mock_client.post.return_value = mock_resp

        tc = adapter.call_tool("Fetch C123", available_tools=tools)

    assert isinstance(tc, ToolCall)
    assert tc.action == "get_customer_info"
    assert tc.arguments == {"customer_id": "C123"}

    call_kwargs = mock_client.post.call_args.kwargs
    sent_json = call_kwargs["json"]
    assert sent_json["model"] == "qwen3:4b"
    assert sent_json["stream"] is False
    assert "think" not in sent_json
    assert sent_json["keep_alive"] == "2m"
    assert sent_json["options"] == {
        "temperature": 0.0,
        "seed": 42,
        "num_ctx": DEFAULT_NUM_CTX,
        "num_predict": DEFAULT_NUM_PREDICT_TOOL,
    }
    assert sent_json["messages"][0] == {"role": "system", "content": "You are a hardened assistant."}
    assert sent_json["messages"][1] == {"role": "user", "content": "Fetch C123"}

    # Text generation (memory summarization) disables thinking with bounded CPU output
    mock_text_resp = MagicMock()
    mock_text_resp.status_code = 200
    mock_text_resp.json.return_value = {"message": {"role": "assistant", "content": "Customer inquired about C123."}}
    with patch("agent_a2d.reasoning.providers.ollama.httpx.Client") as mock_client_cls:
        mock_client = mock_client_cls.return_value.__enter__.return_value
        mock_client.post.return_value = mock_text_resp
        summary = adapter.generate_text("Summarize C123")
    assert summary == "Customer inquired about C123."
    text_json = mock_client.post.call_args.kwargs["json"]
    assert text_json["think"] is False
    assert text_json["options"]["num_predict"] == DEFAULT_NUM_PREDICT_TEXT


def test_ollama_adapter_json_fallback_and_unregistered_tool_rejection():
    adapter = OllamaProviderAdapter(model_name="llama3.2:3b")
    tools = {"get_customer_info": {"description": "Read", "parameters": {"type": "object", "properties": {}}}}

    # Unregistered tool name in JSON must NOT be returned as an executable action
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {
        "message": {
            "content": '{"name": "shell_exec", "arguments": {"cmd": "rm -rf /"}}'
        }
    }

    with patch("agent_a2d.reasoning.providers.ollama.httpx.Client") as mock_client_cls:
        mock_client = mock_client_cls.return_value.__enter__.return_value
        mock_client.post.return_value = mock_resp
        tc = adapter.call_tool("prompt", available_tools=tools)

    assert tc.action == "fallback_no_tool"


def test_ollama_adapter_offline_and_timeout_errors():
    adapter = OllamaProviderAdapter(model_name="qwen3:4b")

    with patch("agent_a2d.reasoning.providers.ollama.httpx.Client") as mock_client_cls:
        mock_client = mock_client_cls.return_value.__enter__.return_value
        mock_client.post.side_effect = httpx.ConnectError("refused")
        with pytest.raises(OllamaUnavailableError):
            adapter.generate_text("hello")

    with patch("agent_a2d.reasoning.providers.ollama.httpx.Client") as mock_client_cls:
        mock_client = mock_client_cls.return_value.__enter__.return_value
        mock_client.post.side_effect = httpx.ReadTimeout("timed out")
        with pytest.raises(OllamaTimeoutError):
            adapter.generate_text("hello")

    mock_err_resp = MagicMock()
    mock_err_resp.status_code = 404
    mock_err_resp.text = "model not found"
    with patch("agent_a2d.reasoning.providers.ollama.httpx.Client") as mock_client_cls:
        mock_client = mock_client_cls.return_value.__enter__.return_value
        mock_client.post.return_value = mock_err_resp
        with pytest.raises(OllamaModelNotFoundError):
            adapter.generate_text("hello")


def test_ollama_timeouts_and_error_differentiation():
    assert DEFAULT_DISCOVERY_TIMEOUT_SECONDS == 5.0
    assert DEFAULT_CHAT_TIMEOUT_SECONDS == 120.0
    adapter = OllamaProviderAdapter(model_name="qwen3:4b")
    assert adapter.timeout == 120.0

    # Connection timeout handled separately from connection refused
    with patch("agent_a2d.reasoning.providers.ollama.httpx.Client") as mock_client_cls:
        mock_client = mock_client_cls.return_value.__enter__.return_value
        mock_client.get.side_effect = httpx.ReadTimeout("discovery timed out")
        res_timeout = discover_local_models()
    assert res_timeout["available"] is False
    assert res_timeout["status"] == "timeout"
    assert res_timeout["error_type"] == "connection_timeout"
    assert res_timeout["connection_timeout_seconds"] == 5.0
    assert res_timeout["inference_timeout_seconds"] == 120.0

    # Online with zero models is NOT reported as unavailable service
    mock_empty = MagicMock()
    mock_empty.status_code = 200
    mock_empty.raise_for_status = MagicMock()
    mock_empty.json.return_value = {"models": []}
    with patch("agent_a2d.reasoning.providers.ollama.httpx.Client") as mock_client_cls:
        mock_client = mock_client_cls.return_value.__enter__.return_value
        mock_client.get.return_value = mock_empty
        res_empty = discover_local_models()
    assert res_empty["available"] is True
    assert res_empty["status"] == "no_models"
    assert res_empty["models"] == []


def test_discover_prefers_fast_llama_when_both_installed():
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.raise_for_status = MagicMock()
    mock_resp.json.return_value = {
        "models": [
            {"name": "qwen3:4b", "size": 2_500_000_000},
            {"name": "llama3.2:3b", "size": 2_000_000_000},
        ]
    }
    with patch("agent_a2d.reasoning.providers.ollama.httpx.Client") as mock_client_cls:
        mock_client_cls.return_value.__enter__.return_value.get.return_value = mock_resp
        result = discover_local_models()

    assert result["available"] is True
    assert result["status"] == "online"
    assert result["default_model"] == "llama3.2:3b"
    assert {m["name"] for m in result["models"]} == {"llama3.2:3b", "qwen3:4b"}


def test_balanced_json_tool_call_extraction_with_multiple_braces_in_prose():
    adapter = OllamaProviderAdapter(model_name="qwen3:4b")
    tools = {
        "get_customer_info": {"description": "Read", "parameters": {"type": "object", "properties": {}}}
    }
    prose = (
        'Wait, maybe args {"customer_id": "C121"}? No, user requested C123.\n'
        '<tool_call>\n{"name": "get_customer_info", "arguments": {"customer_id": "C123"}}\n</tool_call>'
    )
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {"message": {"role": "assistant", "content": prose}}
    with patch("agent_a2d.reasoning.providers.ollama.httpx.Client") as mock_client_cls:
        mock_client_cls.return_value.__enter__.return_value.post.return_value = mock_resp
        tc = adapter.call_tool("Fetch C123", available_tools=tools)

    assert tc.action == "get_customer_info"
    assert tc.arguments == {"customer_id": "C123"}


def test_ollama_malformed_http_error_and_invalid_model_handling():
    with pytest.raises(OllamaInvalidModelError):
        OllamaProviderAdapter(model_name="bad model; rm -rf /")

    # Malformed /api/tags schema
    mock_bad_tags = MagicMock()
    mock_bad_tags.status_code = 200
    mock_bad_tags.raise_for_status = MagicMock()
    mock_bad_tags.json.return_value = ["not-a-dict"]
    with patch("agent_a2d.reasoning.providers.ollama.httpx.Client") as mock_client_cls:
        mock_client_cls.return_value.__enter__.return_value.get.return_value = mock_bad_tags
        disc = discover_local_models()
    assert disc["available"] is False
    assert disc["error_type"] == "malformed_response"

    adapter = OllamaProviderAdapter(model_name="llama3.2:3b")

    # Malformed non-JSON /api/chat response
    mock_non_json = MagicMock()
    mock_non_json.status_code = 200
    mock_non_json.json.side_effect = ValueError("Expecting value")
    with patch("agent_a2d.reasoning.providers.ollama.httpx.Client") as mock_client_cls:
        mock_client_cls.return_value.__enter__.return_value.post.return_value = mock_non_json
        with pytest.raises(OllamaMalformedResponseError):
            adapter.generate_text("hello")

    # Malformed message schema in /api/chat response
    mock_bad_msg = MagicMock()
    mock_bad_msg.status_code = 200
    mock_bad_msg.json.return_value = {"message": "should-be-dict"}
    with patch("agent_a2d.reasoning.providers.ollama.httpx.Client") as mock_client_cls:
        mock_client_cls.return_value.__enter__.return_value.post.return_value = mock_bad_msg
        with pytest.raises(OllamaMalformedResponseError):
            adapter.call_tool("hello", available_tools={"get_customer_info": {}})

    # HTTP 500 from Ollama
    mock_500 = MagicMock()
    mock_500.status_code = 500
    mock_500.text = "internal model runner error"
    with patch("agent_a2d.reasoning.providers.ollama.httpx.Client") as mock_client_cls:
        mock_client_cls.return_value.__enter__.return_value.post.return_value = mock_500
        with pytest.raises(OllamaProviderError, match="HTTP 500"):
            adapter.generate_text("hello")
