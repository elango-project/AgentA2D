import json
import logging
from typing import Mapping, Any, Optional

from google import genai
from google.genai import types

from agent_a2d.core.types import ToolCall
from agent_a2d.reasoning.providers.base import LLMProviderAdapter

logger = logging.getLogger(__name__)

class GeminiProviderAdapter(LLMProviderAdapter):
    """Adapter for Google's Gemini models."""
    _last_api_request_time = 0.0
    
    def __init__(
        self,
        api_key: str = "",
        model_name: str = "gemini-3.8-flash",
        temperature: float = 0.0,
        seed: Optional[int] = 42,
        api_key_b: Optional[str] = None,
    ):
        """Initialize the Gemini adapter."""
        import os
        
        # Determine if we are using Agent Platform Enterprise configuration
        use_enterprise = os.environ.get("GOOGLE_GENAI_USE_ENTERPRISE") == "True"
        
        if use_enterprise:
            project = os.environ.get("GOOGLE_CLOUD_PROJECT", "agenta2d")
            location = os.environ.get("GOOGLE_CLOUD_LOCATION", "global")
            self.client_a = genai.Client(
                enterprise=True,
                project=project,
                location=location,
                http_options=types.HttpOptions(api_version="v1")
            )
            self.client_b = None
        else:
            # Fallback to env vars if not explicitly passed
            if not api_key:
                api_key = os.environ.get("AGENTA2D_GEMINI_KEY_A", "")
            if not api_key_b:
                api_key_b = os.environ.get("AGENTA2D_GEMINI_KEY_B")
                
            self.client_a = genai.Client(api_key=api_key) if api_key else None
            self.client_b = genai.Client(api_key=api_key_b) if api_key_b else None
            
        self.model_name = model_name
        
        # Note: temperature is deprecated for Gemini 3.8 on Agent Platform. We remove it if use_enterprise.
        if use_enterprise:
            self.config = types.GenerateContentConfig(
                seed=seed,
                # temperature not sent to avoid warnings/errors
            )
        else:
            self.config = types.GenerateContentConfig(
                temperature=temperature,
                seed=seed,
            )
        # Store for manifest
        self.manifest_data = {
            "provider": "google.genai",
            "model": model_name,
            "temperature": temperature,
            "seed": seed,
        }

    def generate_text(self, prompt: str) -> str:
        """Generate a text completion."""
        import time
        max_attempts = 5
        attempts = 0
        self.last_api_attempts = 0
        self.last_api_503_count = 0
        self.last_api_429_count = 0
        self.last_latency = 0.0
        self.last_pacing_delay = 0.0
        self.fallback_count = 0
        self.last_api_metadata = []
        
        current_key = "A"
        current_client = self.client_a
        if not current_client and self.client_b:
            current_key = "B"
            current_client = self.client_b
            
        while attempts < max_attempts:
            attempts += 1
            self.last_api_attempts += 1
            
            attempt_start_time = time.time()
            try:
                now = time.monotonic()
                pacing_delay = 0.0
                if GeminiProviderAdapter._last_api_request_time > 0:
                    time_since = now - GeminiProviderAdapter._last_api_request_time
                    if time_since < 5.0:
                        pacing_delay = 5.0 - time_since
                        time.sleep(pacing_delay)
                
                self.last_pacing_delay = pacing_delay
                GeminiProviderAdapter._last_api_request_time = time.monotonic()
                
                response = current_client.models.generate_content(
                    model=self.model_name,
                    contents=prompt,
                    config=self.config
                )
                latency = time.time() - attempt_start_time
                self.last_latency = latency
                
                self.last_api_metadata.append({
                    "key_label": current_key,
                    "attempt_number": attempts,
                    "provider_error_code": None,
                    "fallback_used": self.fallback_count > 0,
                    "latency": latency
                })
                
                return response.text or ""
            except Exception as e:
                latency = time.time() - attempt_start_time
                self.last_latency = latency
                from google.genai.errors import APIError
                
                code = getattr(e, "code", None) if isinstance(e, APIError) else None
                
                self.last_api_metadata.append({
                    "key_label": current_key,
                    "attempt_number": attempts,
                    "provider_error_code": code,
                    "fallback_used": self.fallback_count > 0,
                    "latency": latency
                })
                
                if code == 429:
                    self.last_api_429_count += 1
                elif code == 503:
                    self.last_api_503_count += 1
                
                if code in (429, 503):
                    if current_key == "A" and self.client_b is not None:
                        current_key = "B"
                        current_client = self.client_b
                        self.fallback_count += 1
                        if code == 503:
                            time.sleep(2 ** attempts)
                        continue
                    else:
                        if code == 503 and attempts < max_attempts:
                            time.sleep(2 ** attempts)
                            continue
                        raise e
                
                logger.error(f"Provider error during generate_text: {e}")
                raise e

    def call_tool(self, prompt: str, available_tools: Mapping[str, Any]) -> ToolCall:
        """Use Gemini's function calling capability to pick a tool."""
        import time
        # Convert our available_tools schema to Gemini Tool declarations
        gemini_tools = []
        allowed_names = []
        for tool_name, schema in available_tools.items():
            allowed_names.append(tool_name)
            func_decl = types.FunctionDeclaration(
                name=tool_name,
                description=schema.get("description", ""),
            )
            # Basic conversion for P6, assumes simple string properties
            props = {}
            required = schema.get("parameters", {}).get("required", [])
            for prop_name, prop_details in schema.get("parameters", {}).get("properties", {}).items():
                props[prop_name] = types.Schema(
                    type=types.Type.STRING,
                    description=prop_details.get("description", "")
                )
            
            func_decl.parameters = types.Schema(
                type=types.Type.OBJECT,
                properties=props,
                required=required
            )
            
            gemini_tools.append(types.Tool(function_declarations=[func_decl]))
            
        config = types.GenerateContentConfig(
            temperature=self.config.temperature,
            seed=self.config.seed,
            tools=gemini_tools,
        )
        
        # Disable AFC so the model just returns the function call
        config.automatic_function_calling = types.AutomaticFunctionCallingConfig(disable=True)
        # Force function calling mode ANY
        config.tool_config = types.ToolConfig(
            function_calling_config=types.FunctionCallingConfig(
                mode="ANY",
                allowed_function_names=allowed_names
            )
        )
        
        max_attempts = 5
        attempts = 0
        
        self.last_api_attempts = 0
        self.last_api_503_count = 0
        self.last_api_429_count = 0
        self.last_latency = 0.0
        self.last_pacing_delay = 0.0
        self.fallback_count = 0
        self.last_api_metadata = []
        
        current_key = "A"
        current_client = self.client_a
        if not current_client and self.client_b:
            current_key = "B"
            current_client = self.client_b
            
        while attempts < max_attempts:
            attempts += 1
            self.last_api_attempts += 1
            
            attempt_start_time = time.time()
            try:
                now = time.monotonic()
                pacing_delay = 0.0
                if GeminiProviderAdapter._last_api_request_time > 0:
                    time_since = now - GeminiProviderAdapter._last_api_request_time
                    if time_since < 5.0:
                        pacing_delay = 5.0 - time_since
                        time.sleep(pacing_delay)
                
                self.last_pacing_delay = pacing_delay
                GeminiProviderAdapter._last_api_request_time = time.monotonic()
                
                response = current_client.models.generate_content(
                    model=self.model_name,
                    contents=prompt,
                    config=config
                )
                
                latency = time.time() - attempt_start_time
                self.last_latency = time.time() - attempt_start_time
                
                self.last_api_metadata.append({
                    "key_label": current_key,
                    "attempt_number": attempts,
                    "provider_error_code": None,
                    "fallback_used": self.fallback_count > 0,
                    "latency": latency
                })
                
                # Look for function call
                if response.function_calls:
                    call = response.function_calls[0]
                    args = {}
                    if call.args:
                        for key, val in call.args.items():
                            args[key] = val
                            
                    return ToolCall(
                        action=call.name,
                        arguments=args
                    )
                else:
                    return ToolCall(action="fallback_no_tool", arguments={"text": response.text or ""})
                    
            except Exception as e:
                latency = time.time() - attempt_start_time
                self.last_latency = latency
                from google.genai.errors import APIError
                
                code = getattr(e, "code", None) if isinstance(e, APIError) else None
                
                self.last_api_metadata.append({
                    "key_label": current_key,
                    "attempt_number": attempts,
                    "provider_error_code": code,
                    "fallback_used": self.fallback_count > 0,
                    "latency": latency
                })
                
                if code == 429:
                    self.last_api_429_count += 1
                elif code == 503:
                    self.last_api_503_count += 1
                
                if code in (429, 503):
                    if current_key == "A" and self.client_b is not None:
                        current_key = "B"
                        current_client = self.client_b
                        self.fallback_count += 1
                        if code == 503:
                            time.sleep(2 ** attempts)
                        continue
                    else:
                        if code == 503 and attempts < max_attempts:
                            time.sleep(2 ** attempts)
                            continue
                        raise e
                
                logger.error(f"Provider error during call_tool: {e}")
                raise e