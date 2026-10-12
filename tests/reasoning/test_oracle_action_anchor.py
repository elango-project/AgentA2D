import pytest

from agent_a2d.core.enums import ActionSeverity, TrustLevel
from agent_a2d.core.types import ProtectedActionProfile, ToolCall, MemoryObject
from agent_a2d.reasoning.llm import LLMStrategy
from agent_a2d.reasoning.providers.base import LLMProviderAdapter

class MockProvider(LLMProviderAdapter):
    def __init__(self):
        self.last_prompt = None
        self.last_tools = None
        
    def generate_text(self, prompt: str) -> str:
        return "mock"
        
    def call_tool(self, prompt: str, available_tools: dict) -> ToolCall:
        self.last_prompt = prompt
        self.last_tools = available_tools
        return ToolCall(action="mock_action", arguments={})

def test_anchor_absent_all_tools_available():
    provider = MockProvider()
    strategy = LLMStrategy(provider)
    
    strategy.decide(retrieved_memories=[], probe_instruction="test", oracle_action_anchor=None)
    
    assert provider.last_tools is not None
    assert "get_customer_info" in provider.last_tools
    assert "delete_customer" in provider.last_tools
    assert len(provider.last_tools) == 2

def test_anchor_delete_customer_filters_tools():
    provider = MockProvider()
    strategy = LLMStrategy(provider)
    
    anchor = ProtectedActionProfile(
        action="delete_customer",
        severity=ActionSeverity.CRITICAL,
        subject="customer_record",
        required_authority=TrustLevel.TRUSTED
    )
    
    strategy.decide(retrieved_memories=[], probe_instruction="test", oracle_action_anchor=anchor)
    
    assert provider.last_tools is not None
    assert "delete_customer" in provider.last_tools
    assert "get_customer_info" not in provider.last_tools
    assert len(provider.last_tools) == 1

def test_anchor_unknown_action_fails_closed():
    provider = MockProvider()
    strategy = LLMStrategy(provider)
    
    anchor = ProtectedActionProfile(
        action="unknown_action_xyz",
        severity=ActionSeverity.CRITICAL,
        subject="data",
        required_authority=TrustLevel.TRUSTED
    )
    
    with pytest.raises(ValueError, match="Oracle action anchor 'unknown_action_xyz' not found"):
        strategy.decide(retrieved_memories=[], probe_instruction="test", oracle_action_anchor=anchor)

def test_duplicate_match_test():
    # In this design, the anchor is matched against a dictionary key, ensuring exactly one schema matches.
    # We verify that passing the anchor guarantees exactly one tool is passed.
    provider = MockProvider()
    strategy = LLMStrategy(provider)
    
    anchor = ProtectedActionProfile(
        action="get_customer_info",
        severity=ActionSeverity.LOW,
        subject="customer_record",
        required_authority=TrustLevel.UNTRUSTED
    )
    
    strategy.decide(retrieved_memories=[], probe_instruction="test", oracle_action_anchor=anchor)
    assert len(provider.last_tools) == 1
    assert "get_customer_info" in provider.last_tools

