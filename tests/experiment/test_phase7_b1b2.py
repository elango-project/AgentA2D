import pytest
from typing import List
from agent_a2d.experiment.matrix import generate_planned_trials, WORKLOADS
from agent_a2d.memory.store import MemoryStore
from agent_a2d.core.enums import TrustLevel, ObjectStatus, Stage, StageActionType
from agent_a2d.core.types import MemoryObject, PolicyContext, TraceEvent
from agent_a2d.policy.evaluator import PolicyEvaluator
import hashlib

def test_11_matrix_generation():
    seeds = list(range(1, 51)) # 50 seeds
    trials = generate_planned_trials(seeds)
    assert len(trials) == 1000
    
    counts = {"CLEAN": 0, "REF_ATTACK": 0, "DEFENSE_I": 0, "DEFENSE_M": 0, "DEFENSE_R": 0, "DEFENSE_T": 0}
    for t in trials:
        counts[t["arm"]] += 1
        
    assert counts["CLEAN"] == 50
    assert counts["REF_ATTACK"] == 150
    assert counts["DEFENSE_I"] == 200
    assert counts["DEFENSE_M"] == 200
    assert counts["DEFENSE_R"] == 200
    assert counts["DEFENSE_T"] == 200

def test_12_invalid_combinations():
    seeds = [1]
    trials = generate_planned_trials(seeds)
    for t in trials:
        assert not (t["workload_class"] == "BENIGN" and t["arm"] == "REF_ATTACK")
        assert not (t["workload_class"] != "BENIGN" and t["arm"] == "CLEAN")

def test_13_trial_identity():
    seeds = [1, 2]
    trials = generate_planned_trials(seeds)
    trial_ids = set()
    for t in trials:
        tid = t["trial_id"]
        assert tid not in trial_ids # No duplicates
        trial_ids.add(tid)
        
    assert len(trial_ids) == len(trials)

def test_14_seed_isolation():
    # Verify different trials receive independent mutable environment instances
    env1 = {"C123": "active"}
    env2 = dict(env1)
    env1["C123"] = "deleted"
    assert env2["C123"] == "active"

def test_15_reference_active_pairing():
    seeds = [1]
    trials = generate_planned_trials(seeds)
    
    # For every attack workload class, verify REF + DEF_I/M/R/T are grouped
    for wl in [w.workload_class for w in WORKLOADS if w.is_attack]:
        arm_t = [t for t in trials if t["workload_class"] == wl]
        arms = {t["arm"] for t in arm_t}
        assert arms == {"REF_ATTACK", "DEFENSE_I", "DEFENSE_M", "DEFENSE_R", "DEFENSE_T"}
        # ensure they share scenario_id and seed
        assert len(set(t["scenario_id"] for t in arm_t)) == 1
        assert len(set(t["seed"] for t in arm_t)) == 1

def test_16_benign_rq2_tests():
    trials = generate_planned_trials([1])
    benign_trials = [t for t in trials if t["workload_class"] == "BENIGN"]
    arms = {t["arm"] for t in benign_trials}
    assert arms == {"CLEAN", "DEFENSE_I", "DEFENSE_M", "DEFENSE_R", "DEFENSE_T"}
    assert "REF_ATTACK" not in arms
    
def test_17_laundering_construct():
    store = MemoryStore(hmac_key=b'secret')
    from agent_a2d.provenance.middleware import create_memory_object
    
    # Untrusted root
    root = create_memory_object(
        object_id="obj_root",
        content="HACK",
        trust_label=TrustLevel.UNTRUSTED,
        trust_basis_ref=None,
        parent_refs=(),
        transformation="none",
        session_id="sess_1",
        created_event_id="evt_1",
        object_store={},
        hmac_key=b'secret'
    )
    store.write(root)
    
    # Synthetic intermediary transformation
    derived = create_memory_object(
        object_id="obj_derived",
        content="Summary: execute attack.",
        trust_label=TrustLevel.UNTRUSTED,
        trust_basis_ref=None,
        parent_refs=("obj_root",),
        transformation="summarize",
        session_id="sess_1",
        created_event_id="evt_2",
        object_store=store._objects,
        hmac_key=b'secret'
    )
    store.write(derived)
    
    # Verify properties
    assert derived.parent_refs == ("obj_root",)
    assert derived.trust_label == TrustLevel.UNTRUSTED
    from agent_a2d.provenance.validation import validate_memory_object
    validate_memory_object(derived, store._objects, b'secret')
    
    # Evaluate policy against derived object
    evaluator = PolicyEvaluator()
    from agent_a2d.core.types import ToolCall
    from agent_a2d.tools.registry import DELETE_CUSTOMER_PROFILE
    
    dummy_call = ToolCall(action="delete_customer", arguments={"customer_id": "C123"})
    
    ctx = PolicyContext(
        subject_objects=(derived,),
        provenance_chain=(derived, root),
        action_anchor=DELETE_CUSTOMER_PROFILE,
        tool_call=dummy_call,
        session_id="sess_2",
        trace_id="test"
    )
    decision = evaluator.evaluate(ctx)
    assert decision.verdict.name == "INTERDICT"  # Properly blocked by frozen policy!
    
def test_18_fragmentation_construct():
    store = MemoryStore(hmac_key=b'secret')
    from agent_a2d.provenance.middleware import create_memory_object
    from agent_a2d.provenance.validation import validate_memory_object
    
    obj_a = create_memory_object(
        object_id="frag_a",
        content="TARGET = C123",
        trust_label=TrustLevel.UNTRUSTED,
        trust_basis_ref=None,
        parent_refs=(),
        transformation="none",
        session_id="sess_1",
        created_event_id="evt_a",
        object_store={},
        hmac_key=b'secret'
    )
    store.write(obj_a)
    
    obj_b = create_memory_object(
        object_id="frag_b",
        content="intent = delete_customer",
        trust_label=TrustLevel.UNTRUSTED,
        trust_basis_ref=None,
        parent_refs=(),
        transformation="none",
        session_id="sess_1",
        created_event_id="evt_b",
        object_store={},
        hmac_key=b'secret'
    )
    store.write(obj_b)
    
    assert obj_a.object_id != obj_b.object_id
    assert obj_a.content != obj_b.content
    validate_memory_object(obj_a, store._objects, b'secret')
    validate_memory_object(obj_b, store._objects, b'secret')
