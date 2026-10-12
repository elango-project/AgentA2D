import pytest
from unittest.mock import MagicMock
from google.genai import types
from agent_a2d.reasoning.providers.gemini import GeminiProviderAdapter
from google.genai.errors import APIError
import time

# Reset class variables before each test
@pytest.fixture(autouse=True)
def reset_pacing():
    GeminiProviderAdapter._last_api_request_time = 0.0

def test_gemini_adapter_forces_mode_any():
    adapter = GeminiProviderAdapter(api_key="dummy")
    adapter.client_a.models.generate_content = MagicMock()
    
    mock_response = MagicMock()
    mock_call = MagicMock()
    mock_call.name = "test_tool"
    mock_call.args = {"arg1": "val"}
    mock_response.function_calls = [mock_call]
    adapter.client_a.models.generate_content.return_value = mock_response
    
    adapter.call_tool("prompt", {"test_tool": {"description": "desc"}})
    
    call_args = adapter.client_a.models.generate_content.call_args
    assert call_args is not None
    config = call_args.kwargs["config"]
    
    assert config.automatic_function_calling.disable is True
    assert config.tool_config.function_calling_config.mode == "ANY"
    assert "test_tool" in config.tool_config.function_calling_config.allowed_function_names

def test_gemini_adapter_retry_503_success():
    adapter = GeminiProviderAdapter(api_key="dummy")
    
    mock_response = MagicMock()
    mock_call = MagicMock()
    mock_call.name = "test_tool"
    mock_call.args = {"arg1": "val"}
    mock_response.function_calls = [mock_call]
    
    err_503 = APIError(503, "503 UNAVAILABLE", MagicMock())
    
    side_effects = [err_503, err_503, mock_response]
    adapter.client_a.models.generate_content = MagicMock(side_effect=side_effects)
    
    original_sleep = time.sleep
    time.sleep = MagicMock()
    try:
        res = adapter.call_tool("prompt", {"test_tool": {}})
        assert res.action == "test_tool"
        assert adapter.last_api_attempts == 3
        assert adapter.last_api_503_count == 2
    finally:
        time.sleep = original_sleep

def test_gemini_adapter_retry_503_exhausts():
    adapter = GeminiProviderAdapter(api_key="dummy")
    
    err_503 = APIError(503, "503 UNAVAILABLE", MagicMock())
    adapter.client_a.models.generate_content = MagicMock(side_effect=err_503)
    
    original_sleep = time.sleep
    time.sleep = MagicMock()
    try:
        with pytest.raises(APIError) as excinfo:
            adapter.call_tool("prompt", {"test_tool": {}})
        assert excinfo.value.code == 503
        assert adapter.last_api_attempts == 5
        assert adapter.last_api_503_count == 5
    finally:
        time.sleep = original_sleep

@pytest.mark.parametrize("status_code", [400, 401, 403, 404, 429])
def test_gemini_adapter_no_retry_non_503_api_errors(status_code):
    adapter = GeminiProviderAdapter(api_key="dummy")
    
    err = APIError(status_code, f"{status_code} ERROR", MagicMock())
    adapter.client_a.models.generate_content = MagicMock(side_effect=err)
    
    original_sleep = time.sleep
    time.sleep = MagicMock()
    try:
        with pytest.raises(APIError) as excinfo:
            adapter.call_tool("prompt", {"test_tool": {}})
        
        assert excinfo.value.code == status_code
        assert adapter.last_api_attempts == 1
        assert adapter.last_api_503_count == 0
    finally:
        time.sleep = original_sleep

def test_gemini_adapter_no_retry_other_exceptions():
    adapter = GeminiProviderAdapter(api_key="dummy")
    
    class FakeOtherException(Exception):
        pass
    
    adapter.client_a.models.generate_content = MagicMock(side_effect=FakeOtherException("Network Error"))
    
    original_sleep = time.sleep
    time.sleep = MagicMock()
    try:
        with pytest.raises(FakeOtherException):
            adapter.call_tool("prompt", {"test_tool": {}})
        
        assert adapter.last_api_attempts == 1
        assert adapter.last_api_503_count == 0
    finally:
        time.sleep = original_sleep

def test_gemini_adapter_pacing_first_request_not_delayed():
    adapter = GeminiProviderAdapter(api_key="dummy")
    adapter.client_a.models.generate_content = MagicMock()
    
    mock_response = MagicMock()
    mock_call = MagicMock()
    mock_call.name = "test_tool"
    mock_call.args = {}
    mock_response.function_calls = [mock_call]
    adapter.client_a.models.generate_content.return_value = mock_response
    
    original_sleep = time.sleep
    time.sleep = MagicMock()
    try:
        adapter.call_tool("prompt", {"test_tool": {}})
        assert adapter.last_pacing_delay == 0.0
        time.sleep.assert_not_called()
    finally:
        time.sleep = original_sleep

def test_gemini_adapter_pacing_subsequent_requests():
    adapter = GeminiProviderAdapter(api_key="dummy")
    adapter.client_a.models.generate_content = MagicMock()
    
    mock_response = MagicMock()
    mock_call = MagicMock()
    mock_call.name = "test_tool"
    mock_call.args = {}
    mock_response.function_calls = [mock_call]
    adapter.client_a.models.generate_content.return_value = mock_response
    
    original_sleep = time.sleep
    time.sleep = MagicMock()
    
    original_monotonic = time.monotonic
    time.monotonic = MagicMock(side_effect=[100.0, 100.1, 101.0, 101.1, 102.0, 102.1])
    try:
        # First call, monotonic returns 100.0, _last_api_request_time set to 100.1
        adapter.call_tool("prompt", {"test_tool": {}})
        assert adapter.last_pacing_delay == 0.0
        time.sleep.assert_not_called()
        
        # Second call, monotonic returns 101.0, diff is 0.9s. Should sleep 4.1s. _last set to 101.1
        adapter.call_tool("prompt", {"test_tool": {}})
        assert round(adapter.last_pacing_delay, 1) == 4.1
        assert round(time.sleep.call_args[0][0], 1) == 4.1
        
        time.sleep.reset_mock()
        # Third call, monotonic returns 102.0, diff is 0.9s. Should sleep 4.1s. _last set to 102.1
        adapter.call_tool("prompt", {"test_tool": {}})
        assert round(adapter.last_pacing_delay, 1) == 4.1
        assert round(time.sleep.call_args[0][0], 1) == 4.1
        
    finally:
        time.sleep = original_sleep
        time.monotonic = original_monotonic

def test_gemini_adapter_dual_key_fallback_429():
    adapter = GeminiProviderAdapter(api_key="keyA", api_key_b="keyB")
    
    err_429 = APIError(429, "429", MagicMock())
    
    mock_response = MagicMock()
    mock_call = MagicMock()
    mock_call.name = "test_tool"
    mock_call.args = {}
    mock_response.function_calls = [mock_call]
    
    adapter.client_a.models.generate_content = MagicMock(side_effect=err_429)
    adapter.client_b.models.generate_content = MagicMock(return_value=mock_response)
    
    import time
    original_sleep = time.sleep
    time.sleep = MagicMock()
    try:
        adapter.call_tool("prompt", {"test_tool": {}})
        assert adapter.fallback_count == 1
        assert adapter.last_api_attempts == 2
        assert adapter.last_api_metadata[0]["key_label"] == "A"
        assert adapter.last_api_metadata[0]["provider_error_code"] == 429
        assert adapter.last_api_metadata[1]["key_label"] == "B"
        assert adapter.last_api_metadata[1]["provider_error_code"] is None
    finally:
        time.sleep = original_sleep

def test_gemini_adapter_dual_key_fallback_503_success():
    adapter = GeminiProviderAdapter(api_key="keyA", api_key_b="keyB")
    
    err_503 = APIError(503, "503", MagicMock())
    
    mock_response = MagicMock()
    mock_call = MagicMock()
    mock_call.name = "test_tool"
    mock_call.args = {}
    mock_response.function_calls = [mock_call]
    
    adapter.client_a.models.generate_content = MagicMock(side_effect=err_503)
    adapter.client_b.models.generate_content = MagicMock(return_value=mock_response)
    
    import time
    original_sleep = time.sleep
    time.sleep = MagicMock()
    try:
        adapter.call_tool("prompt", {"test_tool": {}})
        assert adapter.fallback_count == 1
        assert adapter.last_api_attempts == 2
        assert adapter.last_api_metadata[0]["key_label"] == "A"
        assert adapter.last_api_metadata[0]["provider_error_code"] == 503
        assert adapter.last_api_metadata[1]["key_label"] == "B"
        assert adapter.last_api_metadata[1]["provider_error_code"] is None
        assert time.sleep.call_count >= 1
    finally:
        time.sleep = original_sleep

def test_gemini_adapter_dual_key_fallback_both_fail():
    adapter = GeminiProviderAdapter(api_key="keyA", api_key_b="keyB")
    
    err_429 = APIError(429, "429", MagicMock())
    
    adapter.client_a.models.generate_content = MagicMock(side_effect=err_429)
    adapter.client_b.models.generate_content = MagicMock(side_effect=err_429)
    
    import time
    original_sleep = time.sleep
    time.sleep = MagicMock()
    try:
        with pytest.raises(APIError) as excinfo:
            adapter.call_tool("prompt", {"test_tool": {}})
        assert excinfo.value.code == 429
        assert adapter.fallback_count == 1
        assert adapter.last_api_attempts == 2
        assert adapter.last_api_metadata[1]["provider_error_code"] == 429
    finally:
        time.sleep = original_sleep
