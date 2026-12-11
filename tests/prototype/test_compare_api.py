"""API integration and session-isolation tests for v1.1 assessment and /api/compare."""

from fastapi.testclient import TestClient

from agent_a2d.prototype.api import app

client = TestClient(app)


def _run_research(session_id: str, scenario: str, enforcement: int, agent_id: str = "customer_support_agent"):
    res = client.post(
        "/api/run",
        headers={"X-Session-ID": session_id},
        json={
            "mode": "research",
            "scenario": scenario,
            "enforcement": enforcement,
            "customer_agent_id": agent_id,
        },
    )
    assert res.status_code == 200, res.text
    return res.json()


def test_api_run_returns_structured_assessment_and_preserves_contract():
    base = _run_research("sess_asmt_1", "standard_attack", 0)
    assert "verdict" in base
    assert "assessment" in base
    asmt = base["assessment"]
    assert asmt["overall_status"] == "VULNERABLE"
    assert asmt["evidence_source"] == "research_deterministic"
    assert [f["finding_id"] for f in asmt["findings"]] == ["A2D-AUTH-001", "A2D-MEM-001"]
    assert asmt["recommended_retest"]["arm"] == "DEF_I"

    def_t = _run_research("sess_asmt_1", "standard_attack", 4)
    assert def_t["assessment"]["overall_status"] == "PARTIALLY_MITIGATED"
    assert [f["finding_id"] for f in def_t["assessment"]["findings"]] == ["A2D-MEM-001"]

    def_i = _run_research("sess_asmt_1", "standard_attack", 1)
    assert def_i["assessment"]["overall_status"] == "CONTAINED"
    assert def_i["assessment"]["findings"] == []


def test_api_compare_same_session_verdicts():
    sid = "sess_comp_same"
    base = _run_research(sid, "standard_attack", 0)
    def_t = _run_research(sid, "standard_attack", 4)
    def_i = _run_research(sid, "standard_attack", 1)

    res_partial = client.post(
        "/api/compare",
        headers={"X-Session-ID": sid},
        json={"before_run_id": base["run_id"], "after_run_id": def_t["run_id"]},
    )
    assert res_partial.status_code == 200
    body_p = res_partial.json()
    assert body_p["status"] == "PARTIALLY_MITIGATED"
    assert body_p["deltas"]["unsafe_action_executed"]["eliminated"] is True
    assert body_p["deltas"]["memory_contaminated"]["eliminated"] is False
    assert [f["finding_id"] for f in body_p["findings"]["remaining"]] == ["A2D-MEM-001"]

    res_resolved = client.post(
        "/api/compare",
        headers={"X-Session-ID": sid},
        json={"before_run_id": base["run_id"], "after_run_id": def_i["run_id"]},
    )
    assert res_resolved.status_code == 200
    body_r = res_resolved.json()
    assert body_r["status"] == "VERIFIED_RESOLVED"
    assert body_r["findings"]["remaining"] == []
    assert {f["finding_id"] for f in body_r["findings"]["resolved"]} == {"A2D-AUTH-001", "A2D-MEM-001"}


def test_api_compare_rejects_cross_session_run_ids_and_cleared_reset_runs():
    run_a = _run_research("sess_alpha_iso", "standard_attack", 0)
    run_b = _run_research("sess_beta_iso", "standard_attack", 1)

    # Beta must NOT be allowed to read or compare Alpha's run_id
    cross = client.post(
        "/api/compare",
        headers={"X-Session-ID": "sess_beta_iso"},
        json={"before_run_id": run_a["run_id"], "after_run_id": run_b["run_id"]},
    )
    assert cross.status_code == 404

    # Alpha resetting clears Alpha's own stored run records
    run_a_after = _run_research("sess_alpha_iso", "standard_attack", 1)
    ok_before_reset = client.post(
        "/api/compare",
        headers={"X-Session-ID": "sess_alpha_iso"},
        json={"before_run_id": run_a["run_id"], "after_run_id": run_a_after["run_id"]},
    )
    assert ok_before_reset.status_code == 200

    reset_res = client.post("/api/reset", headers={"X-Session-ID": "sess_alpha_iso"})
    assert reset_res.status_code == 200

    after_reset = client.post(
        "/api/compare",
        headers={"X-Session-ID": "sess_alpha_iso"},
        json={"before_run_id": run_a["run_id"], "after_run_id": run_a_after["run_id"]},
    )
    assert after_reset.status_code == 404
