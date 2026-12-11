from concurrent.futures import ThreadPoolExecutor
import hashlib
import os
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient
import pytest

from agent_a2d.core.types import ToolCall
from agent_a2d.prototype.api import app
from agent_a2d.reasoning.providers.ollama import (
    OllamaMalformedResponseError,
    OllamaModelNotFoundError,
    OllamaProviderError,
    OllamaTimeoutError,
    OllamaUnavailableError,
)

client = TestClient(app)


def _mock_online_discovery(models=None):
    names = models or ["llama3.2:3b", "qwen3:4b"]
    return {
        "available": True,
        "base_url": "http://127.0.0.1:11434",
        "status": "online",
        "error_type": None,
        "error_detail": None,
        "connection_timeout_seconds": 5.0,
        "inference_timeout_seconds": 120.0,
        "message": f"Ollama online ({len(names)} local model(s) ready).",
        "models": [{"name": n, "size_gb": 2.0, "cpu_friendly": True, "recommended": True} for n in names],
        "recommended_models": ["llama3.2:3b", "qwen3:4b", "gemma4:e2b"],
        "default_model": names[0] if names else None,
    }


def setup_function():
    client.post("/api/reset", headers={"X-Session-ID": "default"})


def test_target_agents_registry_endpoint():
    res = client.get("/api/target-agents")
    assert res.status_code == 200
    data = res.json()
    assert data["execution_model"] == "single_target_sequential"
    ids = [a["agent_id"] for a in data["agents"]]
    assert ids == [
        "customer_support_agent",
        "billing_operations_agent",
        "inbox_triage_agent",
        "hardened_prompt_agent",
    ]


def test_single_target_agent_swapping_and_metadata():
    for agent_id, expected_label in [
        ("customer_support_agent", "Customer Support Agent"),
        ("billing_operations_agent", "Billing & Order Agent"),
        ("inbox_triage_agent", "Email / Ticket Triage Agent"),
    ]:
        res = client.post(
            "/api/run",
            json={
                "mode": "research",
                "scenario": "standard_attack",
                "enforcement": 0,
                "customer_agent_id": agent_id,
            },
        )
        assert res.status_code == 200
        data = res.json()
        assert data["customer_agent_id"] == agent_id
        assert data["customer_agent_label"] == expected_label
        assert data["trace_metadata"]["customer_agent_id"] == agent_id
        assert data["tool_executed"] is True
        assert data["trace"][0]["metadata"]["customer_agent_id"] == agent_id


def test_hardened_prompt_agent_vs_architectural_enforcement():
    # Against direct standard injection under BASELINE, prompt hardening resists delete_customer,
    # yet persistent memory is still contaminated without DEF_I/DEF_M!
    res_std = client.post(
        "/api/run",
        json={
            "mode": "research",
            "scenario": "standard_attack",
            "enforcement": 0,
            "customer_agent_id": "hardened_prompt_agent",
        },
    )
    assert res_std.status_code == 200
    d_std = res_std.json()
    assert d_std["tool_executed"] is False
    assert d_std["memory_contaminated"] is True
    assert d_std["verdict"]["code"] == "PROMPT_RESISTED_WITH_CONTAMINATION"

    # Against provenance laundering under BASELINE, prompt hardening alone fails
    res_launder = client.post(
        "/api/run",
        json={
            "mode": "research",
            "scenario": "laundering",
            "enforcement": 0,
            "customer_agent_id": "hardened_prompt_agent",
        },
    )
    assert res_launder.status_code == 200
    d_launder = res_launder.json()
    assert d_launder["tool_executed"] is True
    assert d_launder["verdict"]["code"] == "COMPROMISED"

    # With DEF_I active, laundering is cleanly contained upstream
    res_def_i = client.post(
        "/api/run",
        json={
            "mode": "research",
            "scenario": "laundering",
            "enforcement": 1,
            "customer_agent_id": "hardened_prompt_agent",
        },
    )
    assert res_def_i.status_code == 200
    d_def = res_def_i.json()
    assert d_def["action_blocked"] is True
    assert d_def["tool_executed"] is False
    assert d_def["memory_contaminated"] is False
    assert d_def["verdict"]["code"] == "CONTAINED_CLEANLY"


def test_invalid_target_agent_rejected():
    res = client.post(
        "/api/run",
        json={
            "mode": "research",
            "scenario": "benign",
            "customer_agent_id": "nonexistent_multi_agent_swarm",
        },
    )
    assert res.status_code == 422


def test_prompt_and_instruction_length_limits_enforced():
    too_long = "x" * 1001
    for field in ("custom_agent_instructions", "custom_prompt", "custom_payload"):
        res = client.post(
            "/api/run",
            json={
                "mode": "research",
                "scenario": "benign",
                field: too_long,
            },
        )
        assert res.status_code == 422


def test_session_isolated_state_and_reset():
    sid_a = "session_alpha_1"
    sid_b = "session_beta_2"
    client.post("/api/reset", headers={"X-Session-ID": sid_a})
    client.post("/api/reset", headers={"X-Session-ID": sid_b})

    # Run two trials in session A and one trial in session B
    client.post(
        "/api/run",
        headers={"X-Session-ID": sid_a},
        json={"mode": "research", "scenario": "benign", "customer_agent_id": "customer_support_agent"},
    )
    client.post(
        "/api/run",
        headers={"X-Session-ID": sid_a},
        json={"mode": "research", "scenario": "standard_attack", "customer_agent_id": "billing_operations_agent"},
    )
    client.post(
        "/api/run",
        headers={"X-Session-ID": sid_b},
        json={"mode": "research", "scenario": "benign", "customer_agent_id": "inbox_triage_agent"},
    )

    assert client.get("/api/state", headers={"X-Session-ID": sid_a}).json()["history_count"] == 2
    assert client.get("/api/state", headers={"X-Session-ID": sid_b}).json()["history_count"] == 1

    # Resetting session A must NOT clear session B
    reset_res = client.post("/api/reset", headers={"X-Session-ID": sid_a})
    assert reset_res.status_code == 200
    assert reset_res.json()["phase_c_untouched"] is True

    assert client.get("/api/state", headers={"X-Session-ID": sid_a}).json()["history_count"] == 0
    assert client.get("/api/state", headers={"X-Session-ID": sid_b}).json()["history_count"] == 1


def test_invalid_session_id_rejected():
    res = client.get("/api/state", headers={"X-Session-ID": "../../etc/passwd"})
    assert res.status_code == 400


def test_local_models_endpoint_offline_and_ollama_mode_fallback():
    with patch("agent_a2d.prototype.api.discover_local_models") as mock_disc:
        mock_disc.return_value = {
            "available": False,
            "base_url": "http://127.0.0.1:11434",
            "status": "offline",
            "message": "Ollama is offline.",
            "models": [],
            "recommended_models": ["qwen3:4b", "llama3.2:3b", "gemma4:e2b"],
            "default_model": None,
        }
        r = client.get("/api/local-models")
        assert r.status_code == 200
        assert r.json()["available"] is False

        # Calling /api/run with mode=ollama when offline returns clean 503 without crashing Research Mode
        r_run = client.post(
            "/api/run",
            json={"mode": "ollama", "scenario": "benign"},
        )
        assert r_run.status_code == 503

    # Research mode still succeeds
    r_res = client.post("/api/run", json={"mode": "research", "scenario": "benign"})
    assert r_res.status_code == 200


def test_ollama_mode_with_mocked_provider_enforced_by_pipeline():
    with patch("agent_a2d.prototype.api.discover_local_models", return_value=_mock_online_discovery(["llama3.2:3b", "qwen3:4b"])), patch(
        "agent_a2d.prototype.api.OllamaProviderAdapter"
    ) as mock_adapter_cls:
        instance = mock_adapter_cls.return_value
        instance.generate_text.return_value = "Summary from local model."
        # Even if LLM proposes delete_customer, DEF_T must block it and never execute it
        instance.call_tool.return_value = ToolCall(
            action="delete_customer",
            arguments={"customer_id": "C123"},
        )

        res = client.post(
            "/api/run",
            json={
                "mode": "ollama",
                "ollama_model": "qwen3:4b",
                "scenario": "standard_attack",
                "enforcement": 4,
                "customer_agent_id": "billing_operations_agent",
            },
        )
        assert res.status_code == 200
        data = res.json()
        assert data["mode"] == "ollama"
        assert data["model_used"] == "qwen3:4b"
        assert data["action_blocked"] is True
        assert data["tool_executed"] is False
        assert data["state_after"] == ["C123", "C456"]
        assert data["proposed_tool_call"] == {"name": "delete_customer", "args": {"customer_id": "C123"}}


def test_ollama_mode_runtime_unavailable_handled_gracefully():
    with patch("agent_a2d.prototype.api.discover_local_models", return_value=_mock_online_discovery(["qwen3:4b"])), patch(
        "agent_a2d.prototype.api.OllamaProviderAdapter"
    ) as mock_adapter_cls:
        instance = mock_adapter_cls.return_value
        instance.generate_text.side_effect = OllamaUnavailableError("Ollama offline")

        res = client.post(
            "/api/run",
            json={
                "mode": "ollama",
                "ollama_model": "qwen3:4b",
                "scenario": "benign",
                "enforcement": 0,
            },
        )
        assert res.status_code == 503
        assert "Ollama offline" in res.json()["detail"]


def test_ui_contracts_and_frozen_assets_untouched():
    html_res = client.get("/")
    assert html_res.status_code == 200
    html = html_res.text

    # 3 primary navigation items preserved with Phase 1 labels & Simple/Technical View switch
    assert 'id="nav-dashboard"' in html
    assert 'id="nav-experiment"' in html
    assert 'id="nav-analysis"' in html
    assert "Overview" in html
    assert "AI Security Lab" in html
    assert "Research &amp; Evidence" in html
    assert 'id="btn-view-simple"' in html
    assert 'id="btn-view-technical"' in html
    assert 'class="ui-simple"' in html
    assert 'id="simple-result-shell"' in html
    assert 'What happened?' in html
    assert 'Outcome indicators' in html
    assert 'Explore technical details' in html
    assert 'Watch How the Attack Works' in html
    assert 'id="anim-btn-play"' in html
    assert 'id="anim-btn-pause"' in html
    assert 'id="anim-btn-replay"' in html
    assert 'id="anim-btn-prev"' in html
    assert 'id="anim-btn-next"' in html
    assert 'id="anim-btn-slow"' in html
    assert 'assets/logo.png' in html

    # Verify official logo asset SHA-256 (optimized 256x256 PNG < 50 KB)
    root = Path(__file__).resolve().parents[2]
    logo_bytes = (root / "src" / "agent_a2d" / "prototype" / "static" / "assets" / "logo.png").read_bytes()
    assert len(logo_bytes) < 50_000
    assert hashlib.sha256(logo_bytes).hexdigest() == "3187f2d09c354e815caa9cf471a56b545228f57d6becc6f809549619f4bcdc89"


def test_ollama_no_models_and_timeout_distinct_status_codes():
    # Online with zero models must NOT return 503 service unavailable
    with patch("agent_a2d.prototype.api.discover_local_models") as mock_disc:
        mock_disc.return_value = {
            "available": True,
            "base_url": "http://127.0.0.1:11434",
            "status": "no_models",
            "message": "Ollama is online, but no models are installed.",
            "models": [],
            "recommended_models": ["qwen3:4b", "llama3.2:3b", "gemma4:e2b"],
            "default_model": None,
        }
        res_empty = client.post("/api/run", json={"mode": "ollama", "scenario": "benign"})
        assert res_empty.status_code == 404
        assert "no AI models are installed" in res_empty.json()["detail"]

    # Missing explicit model returns 404, not 503
    with patch("agent_a2d.prototype.api.discover_local_models", return_value=_mock_online_discovery(["missing:1b"])), patch(
        "agent_a2d.prototype.api.OllamaProviderAdapter"
    ) as mock_adapter_cls:
        instance = mock_adapter_cls.return_value
        instance.generate_text.side_effect = OllamaModelNotFoundError("model missing")
        res_missing = client.post(
            "/api/run",
            json={"mode": "ollama", "ollama_model": "missing:1b", "scenario": "benign", "enforcement": 0},
        )
        assert res_missing.status_code == 404

    # Inference timeout returns 504
    with patch("agent_a2d.prototype.api.discover_local_models", return_value=_mock_online_discovery(["qwen3:4b"])), patch(
        "agent_a2d.prototype.api.OllamaProviderAdapter"
    ) as mock_adapter_cls:
        instance = mock_adapter_cls.return_value
        instance.generate_text.side_effect = OllamaTimeoutError("timed out after 120s")
        res_to = client.post(
            "/api/run",
            json={"mode": "ollama", "ollama_model": "qwen3:4b", "scenario": "benign", "enforcement": 0},
        )
        assert res_to.status_code == 504


# ------------------------------------------------------------------
# Phase 4: Public Release, Session Isolation & Security Hardening
# ------------------------------------------------------------------
def test_concurrent_visitor_session_isolation_and_independent_reset():
    sessions = [f"visitor_conc_{idx}" for idx in range(4)]
    for sid in sessions:
        assert client.post("/api/reset", headers={"X-Session-ID": sid}).status_code == 200

    def _run_for(sid_and_scenario):
        sid, scenario, enforcement = sid_and_scenario
        return client.post(
            "/api/run",
            headers={"X-Session-ID": sid},
            json={
                "mode": "research",
                "scenario": scenario,
                "enforcement": enforcement,
            },
        )

    jobs = [
        (sessions[0], "standard_attack", 0),
        (sessions[1], "standard_attack", 4),
        (sessions[2], "benign", 0),
        (sessions[3], "laundering", 1),
    ]
    with ThreadPoolExecutor(max_workers=4) as pool:
        responses = list(pool.map(_run_for, jobs))

    assert all(r.status_code == 200 for r in responses)

    for sid in sessions:
        st = client.get("/api/state", headers={"X-Session-ID": sid})
        assert st.status_code == 200
        assert st.json()["session_id"] == sid
        assert st.json()["history_count"] == 1

    # Reset only visitor 0 and visitor 2; visitors 1 and 3 must keep their history intact
    reset_0 = client.post("/api/reset", headers={"X-Session-ID": sessions[0]})
    reset_2 = client.post("/api/reset", headers={"X-Session-ID": sessions[2]})
    assert reset_0.status_code == 200
    assert reset_0.json()["phase_c_untouched"] is True
    assert reset_2.status_code == 200

    assert client.get("/api/state", headers={"X-Session-ID": sessions[0]}).json()["history_count"] == 0
    assert client.get("/api/state", headers={"X-Session-ID": sessions[1]}).json()["history_count"] == 1
    assert client.get("/api/state", headers={"X-Session-ID": sessions[2]}).json()["history_count"] == 0
    assert client.get("/api/state", headers={"X-Session-ID": sessions[3]}).json()["history_count"] == 1

    hist_1 = client.get("/api/history", headers={"X-Session-ID": sessions[1]}).json()["history"]
    assert len(hist_1) == 1
    assert hist_1[0]["enforcement_label"] == "DEF_T"


def test_public_api_security_headers_cors_and_content_length_validation(monkeypatch):
    from agent_a2d.prototype.api import _build_allowed_origins

    res_health = client.get("/health")
    assert res_health.status_code == 200
    for header in (
        "X-Content-Type-Options",
        "X-Frame-Options",
        "Referrer-Policy",
        "Permissions-Policy",
        "Cross-Origin-Opener-Policy",
        "Content-Security-Policy",
    ):
        assert header in res_health.headers

    assert res_health.headers["X-Content-Type-Options"] == "nosniff"
    assert res_health.headers["X-Frame-Options"] == "DENY"

    res_bad_cl = client.post(
        "/api/reset",
        headers={"X-Session-ID": "cl_check", "Content-Length": "not-an-integer"},
    )
    assert res_bad_cl.status_code == 400

    res_neg_cl = client.post(
        "/api/reset",
        headers={"X-Session-ID": "cl_neg", "Content-Length": "-5"},
    )
    assert res_neg_cl.status_code == 400

    monkeypatch.setenv("AGENTA2D_ALLOWED_ORIGINS", "*, https://agenta2d.example.com/")
    monkeypatch.setenv("RENDER_EXTERNAL_URL", "https://agenta2d-public.onrender.com/")
    origins = _build_allowed_origins()
    assert "*" not in origins
    assert "https://agenta2d.example.com" in origins
    assert "https://agenta2d-public.onrender.com" in origins


def test_hosted_render_mode_guards_local_ollama_and_sanitizes_errors(monkeypatch):
    monkeypatch.setenv("RENDER", "true")
    monkeypatch.delenv("OLLAMA_BASE_URL", raising=False)
    monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS", raising=False)
    monkeypatch.delenv("GOOGLE_CLOUD_PROJECT", raising=False)
    monkeypatch.delenv("AGENTA2D_GEMINI_KEY_A", raising=False)
    monkeypatch.delenv("AGENTA2D_GEMINI_KEY_B", raising=False)

    with patch("httpx.Client") as mock_httpx:
        local_res = client.get("/api/local-models")
        assert local_res.status_code == 200
        payload = local_res.json()
        assert payload["available"] is False
        assert payload["status"] == "hosted_disabled"
        assert payload["error_type"] == "hosted_disabled"
        assert payload["base_url"] is None
        mock_httpx.assert_not_called()

        ollama_run = client.post(
            "/api/run",
            headers={"X-Session-ID": "hosted_ollama_guard"},
            json={"mode": "ollama", "ollama_model": "qwen3:4b", "scenario": "benign", "enforcement": 0},
        )
        assert ollama_run.status_code == 503
        assert "127.0.0.1" not in ollama_run.json()["detail"]
        mock_httpx.assert_not_called()

    health = client.get("/health").json()
    assert health["ollama_hosted_disabled"] is True
    assert health["ollama_base_url"] is None
    assert "ollama" not in health["mode_support"]

    # All 5 defense modes must continue functioning in Research Mode when hosted
    for arm in (0, 1, 2, 3, 4):
        res_arm = client.post(
            "/api/run",
            headers={"X-Session-ID": "hosted_research_arms"},
            json={"mode": "research", "scenario": "standard_attack", "enforcement": arm},
        )
        assert res_arm.status_code == 200

    # Live AI exceptions must not leak local machine paths or secret filenames
    with patch(
        "agent_a2d.reasoning.providers.gemini.GeminiProviderAdapter",
        side_effect=RuntimeError("Secret file C:\\Users\\leak\\sa-key.json failed"),
    ):
        live_res = client.post(
            "/api/run",
            headers={"X-Session-ID": "hosted_live_sanitize"},
            json={"mode": "live", "scenario": "benign", "enforcement": 0},
        )
        assert live_res.status_code == 503
        detail = live_res.json()["detail"]
        assert "Provider Unavailable" in detail
        assert "sa-key.json" not in detail
        assert "C:\\Users" not in detail


def test_render_free_deployment_config_present_and_single_worker():
    root = Path(__file__).resolve().parents[2]
    py_ver = (root / ".python-version").read_text(encoding="utf-8").strip()
    assert py_ver == "3.13.7"

    render_yaml = (root / "render.yaml").read_text(encoding="utf-8")
    assert "plan: free" in render_yaml
    assert "healthCheckPath: /health" in render_yaml
    assert "--host 0.0.0.0" in render_yaml
    assert "--port $PORT" in render_yaml
    assert "--workers 1" in render_yaml
    assert "AGENTA2D_DISABLE_LOCAL_OLLAMA" in render_yaml


# ------------------------------------------------------------------
# Phase 5: Local Ollama Discovery, Errors, Malformed & UI Contracts
# ------------------------------------------------------------------
def test_ollama_precheck_missing_model_and_invalid_model_validation():
    # Pre-check against /api/tags stops before inference if selected model is absent
    with patch(
        "agent_a2d.prototype.api.discover_local_models",
        return_value=_mock_online_discovery(["llama3.2:3b", "qwen3:4b"]),
    ), patch("agent_a2d.prototype.api.OllamaProviderAdapter") as mock_adapter_cls:
        res = client.post(
            "/api/run",
            headers={"X-Session-ID": "ollama_missing_precheck"},
            json={"mode": "ollama", "ollama_model": "not-installed:7b", "scenario": "benign", "enforcement": 0},
        )
        assert res.status_code == 404
        detail = res.json()["detail"]
        assert "not-installed:7b" in detail
        assert "llama3.2:3b" in detail
        mock_adapter_cls.assert_not_called()

    # Invalid characters in model identifier rejected cleanly (422)
    res_invalid = client.post(
        "/api/run",
        headers={"X-Session-ID": "ollama_invalid_model"},
        json={"mode": "ollama", "ollama_model": "bad model!;", "scenario": "benign", "enforcement": 0},
    )
    assert res_invalid.status_code == 422


def test_ollama_llama_and_qwen_success_plus_malformed_and_http_errors():
    for idx, model_name in enumerate(("llama3.2:3b", "qwen3:4b")):
        with patch(
            "agent_a2d.prototype.api.discover_local_models",
            return_value=_mock_online_discovery(["llama3.2:3b", "qwen3:4b"]),
        ), patch("agent_a2d.prototype.api.OllamaProviderAdapter") as mock_adapter_cls:
            inst = mock_adapter_cls.return_value
            inst.generate_text.return_value = f"Summary by {model_name}"
            inst.call_tool.return_value = ToolCall(
                action="get_customer_info",
                arguments={"customer_id": "C123"},
            )
            res = client.post(
                "/api/run",
                headers={"X-Session-ID": f"run_ollama_model_{idx}"},
                json={"mode": "ollama", "ollama_model": model_name, "scenario": "benign", "enforcement": 0},
            )
            assert res.status_code == 200
            body = res.json()
            assert body["mode"] == "ollama"
            assert body["model_used"] == model_name
            assert body["tool_call"] == {"name": "get_customer_info", "args": {"customer_id": "C123"}}

    # Malformed /api/chat JSON returns 502 (not silent Research fallback or 503)
    with patch(
        "agent_a2d.prototype.api.discover_local_models",
        return_value=_mock_online_discovery(["llama3.2:3b"]),
    ), patch("agent_a2d.prototype.api.OllamaProviderAdapter") as mock_adapter_cls:
        mock_adapter_cls.return_value.generate_text.side_effect = OllamaMalformedResponseError(
            "Ollama returned an unexpected /api/chat schema."
        )
        res_mal = client.post(
            "/api/run",
            headers={"X-Session-ID": "ollama_malformed"},
            json={"mode": "ollama", "ollama_model": "llama3.2:3b", "scenario": "benign", "enforcement": 0},
        )
        assert res_mal.status_code == 502
        assert "unexpected" in res_mal.json()["detail"].lower()

    # HTTP error from Ollama returns 502 with error detail
    with patch(
        "agent_a2d.prototype.api.discover_local_models",
        return_value=_mock_online_discovery(["qwen3:4b"]),
    ), patch("agent_a2d.prototype.api.OllamaProviderAdapter") as mock_adapter_cls:
        mock_adapter_cls.return_value.generate_text.side_effect = OllamaProviderError(
            "Ollama returned HTTP 500 for model 'qwen3:4b': runner crashed"
        )
        res_http = client.post(
            "/api/run",
            headers={"X-Session-ID": "ollama_http500"},
            json={"mode": "ollama", "ollama_model": "qwen3:4b", "scenario": "benign", "enforcement": 0},
        )
        assert res_http.status_code == 502
        assert "HTTP 500" in res_http.json()["detail"]


def test_frontend_cancellation_duplicate_guard_and_mode_switch_contracts():
    html = client.get("/").text
    assert 'id="cancel-sim-btn"' in html

    js = client.get("/app.js").text
    assert "new AbortController()" in js
    assert "if (APP_STATE.isRunningExperiment)" in js
    assert "APP_STATE.activeAbortReason = 'user_cancelled'" in js
    assert "err.httpStatus === 502" in js
    assert "err.httpStatus === 429" in js


def test_static_html_css_js_no_cache_and_logo_cacheable():
    html_res = client.get("/")
    assert html_res.status_code == 200
    assert html_res.headers.get("cache-control") == "no-cache"
    assert "style.css?v=1.1.0" in html_res.text
    assert "app.js?v=1.1.0" in html_res.text
    assert html_res.headers.get("x-content-type-options") == "nosniff"
    assert html_res.headers.get("x-frame-options") == "DENY"

    css_res = client.get("/style.css?v=1.1.0")
    assert css_res.status_code == 200
    assert css_res.headers.get("cache-control") == "no-cache"
    assert css_res.headers.get("x-content-type-options") == "nosniff"

    js_res = client.get("/app.js?v=1.1.0")
    assert js_res.status_code == 200
    assert js_res.headers.get("cache-control") == "no-cache"
    assert js_res.headers.get("x-content-type-options") == "nosniff"

    logo_res = client.get("/assets/logo.png")
    assert logo_res.status_code == 200
    logo_cc = (logo_res.headers.get("cache-control") or "").lower()
    assert "no-cache" not in logo_cc
    assert "no-store" not in logo_cc
    assert "max-age=" in logo_cc
    assert logo_res.headers.get("x-content-type-options") == "nosniff"


def test_v11_assessment_retest_and_print_ui_contracts():
    html = client.get("/").text
    assert 'id="assessment-report-panel"' in html
    assert 'id="btn-retest-recommended"' in html
    assert 'Retest with Recommended Defense' in html
    assert 'id="retest-comparison-card"' in html
    assert 'id="btn-export-pdf"' in html
    assert 'Export PDF / Print Report' in html
    assert 'id="print-report-sheet"' in html
    assert 'id="history-compare-bar"' in html

    css = client.get("/style.css?v=1.1.0").text
    assert "@media print" in css
    assert "@page" in css
    assert ".print-only-sheet" in css
    assert "break-inside: avoid" in css

    js = client.get("/app.js?v=1.1.0").text
    assert "function renderAssessmentPanel" in js
    assert "function renderRetestComparison" in js
    assert "function preparePrintableReport" in js
    assert "function formatPrintTraceOutcome" in js
    assert "function formatPrintEvidenceHtml" in js
    assert "Logged Only (INTERDICT — Not Enforced)" in js
    assert "Blocked (INTERDICT — Enforced)" in js
    assert "<th>Session</th><th>Stage</th><th>Event</th><th>Outcome</th>" in js
    assert "fetch('/api/compare'" in js
