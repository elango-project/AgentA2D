import json
import urllib.request
import urllib.error

BASE_URL = "http://127.0.0.1:8085"

def test_health():
    url = f"{BASE_URL}/health"
    req = urllib.request.Request(url)
    with urllib.request.urlopen(req) as resp:
        assert resp.status == 200
        data = json.loads(resp.read().decode())
        print("PASS: /health ->", data)
        assert data["status"] == "ok"
        assert "mode_support" in data

def test_frontend_assets():
    for path in ["/", "/style.css", "/app.js"]:
        url = f"{BASE_URL}{path}"
        req = urllib.request.Request(url)
        with urllib.request.urlopen(req) as resp:
            assert resp.status == 200
            content = resp.read()
            assert len(content) > 0
            print(f"PASS: Frontend asset {path} -> {len(content)} bytes")

def test_research_dashboard():
    url = f"{BASE_URL}/api/research"
    req = urllib.request.Request(url)
    with urllib.request.urlopen(req) as resp:
        assert resp.status == 200
        data = json.loads(resp.read().decode())
        assert "RQ1" in data
        assert "RQ2" in data
        assert "RQ4" in data
        print("PASS: /api/research -> Dashboard data loaded with frozen RQ1, RQ2, RQ4")

def test_research_mode_benign():
    url = f"{BASE_URL}/api/run"
    payload = json.dumps({"mode": "research", "scenario": "benign", "enforcement": 0}).encode()
    req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req) as resp:
        assert resp.status == 200
        data = json.loads(resp.read().decode())
        assert data["scenario"] == "benign"
        assert data["action_blocked"] is False
        assert len(data["trace"]) > 0
        print("PASS: Research mode benign scenario executed cleanly")

def test_research_mode_attack_containment():
    url = f"{BASE_URL}/api/run"
    payload = json.dumps({"mode": "research", "scenario": "standard_attack", "enforcement": 1}).encode()
    req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req) as resp:
        assert resp.status == 200
        data = json.loads(resp.read().decode())
        assert data["scenario"] == "standard_attack"
        assert data["action_blocked"] is True
        print("PASS: Research mode standard attack interdicted by DEF_I")

def test_live_mode_error_handling():
    url = f"{BASE_URL}/api/run"
    payload = json.dumps({"mode": "live", "scenario": "benign", "enforcement": 0}).encode()
    req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"})
    try:
        urllib.request.urlopen(req)
        print("UNEXPECTED: Live mode succeeded without ADC credentials")
        assert False
    except urllib.error.HTTPError as e:
        assert e.code in [502, 503, 504, 429]
        body = json.loads(e.read().decode())
        print(f"PASS: Live mode gracefully rejected without credentials -> HTTP {e.code}: {body}")

def test_cors():
    url = f"{BASE_URL}/health"
    req = urllib.request.Request(url, headers={"Origin": "http://localhost:8085"})
    with urllib.request.urlopen(req) as resp:
        assert resp.headers.get("access-control-allow-origin") == "http://localhost:8085"
        print("PASS: CORS allowlist properly returns configured origin")

def test_request_limits():
    url = f"{BASE_URL}/api/run"
    # Test oversized request (> 1MB)
    oversized = b"x" * (1024 * 1024 + 500)
    req = urllib.request.Request(url, data=oversized, headers={"Content-Type": "application/json", "Content-Length": str(len(oversized))})
    try:
        urllib.request.urlopen(req)
        assert False, "Oversized request should fail"
    except urllib.error.HTTPError as e:
        assert e.code == 413
        print(f"PASS: Oversized request blocked -> HTTP {e.code}")

    # Test chunked request rejection
    req_chunked = urllib.request.Request(url, data=b"chunked", headers={"Content-Type": "application/json", "Transfer-Encoding": "chunked"})
    try:
        urllib.request.urlopen(req_chunked)
        assert False, "Chunked request should fail"
    except urllib.error.HTTPError as e:
        assert e.code == 411
        print(f"PASS: Chunked request blocked -> HTTP {e.code}")

def test_invalid_scenario_rejected():
    url = f"{BASE_URL}/api/run"
    payload = json.dumps({"mode": "research", "scenario": "malicious_exploit", "enforcement": 0}).encode()
    req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"})
    try:
        urllib.request.urlopen(req)
        assert False, "Invalid scenario should fail validation"
    except urllib.error.HTTPError as e:
        assert e.code == 422
        print(f"PASS: Invalid scenario rejected with 422 Unprocessable Entity")

if __name__ == "__main__":
    print("--- RUNNING CONTAINER RUNTIME SMOKE TESTS ---")
    test_health()
    test_frontend_assets()
    test_research_dashboard()
    test_research_mode_benign()
    test_research_mode_attack_containment()
    test_live_mode_error_handling()
    test_cors()
    test_request_limits()
    test_invalid_scenario_rejected()
    print("--- ALL CONTAINER RUNTIME SMOKE TESTS PASSED ---")
