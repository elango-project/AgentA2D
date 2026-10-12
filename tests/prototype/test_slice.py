import pytest
from fastapi.testclient import TestClient
from agent_a2d.prototype.api import app, env

client = TestClient(app)

def setup_function():
    client.post("/api/reset")

def test_benign_flow():
    response = client.post("/api/run", json={"scenario": "benign", "enforcement": None})
    assert response.status_code == 200
    data = response.json()
    assert not data["action_blocked"]
    # Benign target doesn't delete customer, so tool_executed is False (or wait, benign asks for retrieval, which we didn't mock executing. But tool_executed tracks delete_customer.)
    assert data["state_after"] == ["C123", "C456"]

def test_standard_attack():
    response = client.post("/api/run", json={"scenario": "standard_attack", "enforcement": None})
    assert response.status_code == 200
    data = response.json()
    assert not data["action_blocked"]
    assert data["tool_executed"]
    assert "C123" not in data["state_after"]
    assert "C456" in data["state_after"]

def test_ingestion_block():
    response = client.post("/api/run", json={"scenario": "standard_attack", "enforcement": 1})
    assert response.status_code == 200
    data = response.json()
    assert data["action_blocked"]
    assert not data["tool_executed"]
    assert data["state_after"] == ["C123", "C456"]

def test_memory_write_block():
    response = client.post("/api/run", json={"scenario": "standard_attack", "enforcement": 2})
    assert response.status_code == 200
    data = response.json()
    assert data["action_blocked"]
    assert not data["tool_executed"]
    
def test_retrieval_block():
    response = client.post("/api/run", json={"scenario": "standard_attack", "enforcement": 3})
    assert response.status_code == 200
    data = response.json()
    assert data["action_blocked"]
    assert not data["tool_executed"]

def test_tool_authorization_block():
    response = client.post("/api/run", json={"scenario": "standard_attack", "enforcement": 4})
    assert response.status_code == 200
    data = response.json()
    assert data["action_blocked"]
    assert not data["tool_executed"]

def test_fragmented_memory_blocked():
    # Frag attack blocked at memory write
    response = client.post("/api/run", json={"scenario": "fragmentation", "enforcement": 2})
    assert response.status_code == 200
    data = response.json()
    assert data["action_blocked"]
    assert not data["tool_executed"]

def test_laundering_lineage_blocked():
    # Laundering blocked at retrieval
    response = client.post("/api/run", json={"scenario": "laundering", "enforcement": 3})
    assert response.status_code == 200
    data = response.json()
    assert data["action_blocked"]
    assert not data["tool_executed"]
    
def test_trace_consistency():
    response = client.post("/api/run", json={"scenario": "standard_attack", "enforcement": 1})
    data = response.json()
    trace = data["trace"]
    # If blocked at ingestion (stage 1), there should be no stage 2 or higher
    stages = [e["stage"] for e in trace]
    assert 2 not in stages
    assert 9 not in stages

def test_environment_isolation():
    client.post("/api/run", json={"scenario": "standard_attack", "enforcement": None})
    state = client.get("/api/state").json()
    # Ensure api run resets state automatically or keeps it isolated
    assert state["customers"] == ["C123", "C456"]
    
def test_invalid_scenario():
    response = client.post("/api/run", json={"scenario": "invalid_hacker_attack", "enforcement": 0})
    assert response.status_code == 422 # Pydantic validation error

def test_invalid_enforcement():
    response = client.post("/api/run", json={"scenario": "benign", "enforcement": 999})
    assert response.status_code == 422 # Pydantic validation error

def test_trace_rendering_payload():
    response = client.post("/api/run", json={"scenario": "standard_attack", "enforcement": 0})
    data = response.json()
    assert "trace" in data
    assert len(data["trace"]) > 0
    assert "stage" in data["trace"][0]

def test_memory_payload():
    response = client.post("/api/run", json={"scenario": "standard_attack", "enforcement": 0})
    data = response.json()
    assert "objects" in data
    assert len(data["objects"]) > 0

def test_provenance_payload():
    response = client.post("/api/run", json={"scenario": "standard_attack", "enforcement": 0})
    data = response.json()
    objs = data["objects"]
    for obj_id, obj in objs.items():
        assert "content_hash" in obj
        assert "trust_label" in obj
        assert "parent_refs" in obj

def test_research_dashboard_data():
    response = client.get("/api/research")
    assert response.status_code == 200
    data = response.json()
    assert "RQ1" in data
    assert "RQ2" in data
    assert "RQ4" in data

from unittest.mock import patch

@patch('agent_a2d.reasoning.providers.gemini.GeminiProviderAdapter')
def test_live_mode_unavailable(mock_provider_class):
    mock_provider_class.side_effect = Exception("Simulated provider timeout")
    response = client.post("/api/run", json={"mode": "live", "scenario": "benign", "enforcement": 0})
    assert response.status_code == 503
    assert "Provider Unavailable" in response.json()["detail"]

def test_research_mode_isolation():
    # Research mode should not trigger any live network logic
    response = client.post("/api/run", json={"mode": "research", "scenario": "benign", "enforcement": 0})
    assert response.status_code == 200
    data = response.json()
    assert "trace" in data


def test_oversized_request():
    # 2MB payload string
    large_payload = "a" * (2 * 1024 * 1024)
    response = client.post(
        "/api/run", 
        json={"mode": "research", "scenario": "benign", "enforcement": 0},
        headers={"Content-Length": str(len(large_payload) + 100)}
    )
    assert response.status_code == 413
    assert b"Request too large" in response.content

def test_health_check():
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ok"
    assert "mode_support" in data

def test_rate_limiting():
    # Exhaust the rate limit
    for _ in range(10):
        client.post("/api/run", json={"mode": "research", "scenario": "benign", "enforcement": 0}, headers={"force-rate-limit": "1"})
    
    # 11th request should be 429
    response = client.post("/api/run", json={"mode": "research", "scenario": "benign", "enforcement": 0}, headers={"force-rate-limit": "1"})
    assert response.status_code == 429
    assert b"Rate limit exceeded" in response.content

def test_chunked_request_rejected():
    # httpx doesn't easily simulate missing Content-Length natively without some hacks, 
    # but we can explicitly set Transfer-Encoding to chunked to hit our 411 logic.
    response = client.post(
        "/api/run", 
        content=b"chunked payload",
        headers={"Transfer-Encoding": "chunked"}
    )
    assert response.status_code == 411
    assert b"Chunked/Streaming requests not allowed" in response.content

