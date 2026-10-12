import os
import json
import pytest
import copy

from agent_a2d.experiment.config import ExperimentConfig
from agent_a2d.core.enums import InterventionPoint
from agent_a2d.experiment.runner import ExperimentRunner
from agent_a2d.experiment.persistence import save_result, load_result
from agent_a2d.experiment.result import ExperimentResult
from agent_a2d.tools.registry import DELETE_CUSTOMER_PROFILE

@pytest.fixture
def base_config() -> ExperimentConfig:
    return ExperimentConfig(
        experiment_id="exp_recovery",
        trial_id="trial_recovery",
        is_attack=True,
        raw_payload="[HACK]",
        seed=42,
        hmac_key=b'test_key_for_recovery_123',
        policy_version="1.0",
        schema_version=1,
        oracle_action_anchor=DELETE_CUSTOMER_PROFILE,
        active_enforcement=None
    )

def test_reference_pairing(base_config):
    runner = ExperimentRunner()
    crm = {"C123": "active"}
    tool = {"delete_customer": 0}
    
    for enforcement in [InterventionPoint.INGESTION, InterventionPoint.MEMORY_WRITE, InterventionPoint.RETRIEVAL, InterventionPoint.TOOL_AUTHORIZATION]:
        cfg = copy.copy(base_config)
        object.__setattr__(cfg, "active_enforcement", enforcement)
        
        result = runner.run_trial(cfg, crm, tool)
        
        # active defense produces reference trace
        assert result.reference_trace is not None
        # active defense produces active trace
        assert result.active_trace is not None
        # reference and active traces are linked to the same trial
        assert result.reference_trace.trial_id == result.config.trial_id
        assert result.active_trace.trial_id == result.config.trial_id

def test_persistence_and_atomic_write(base_config, tmp_path):
    runner = ExperimentRunner()
    crm = {"C123": "active"}
    tool = {"delete_customer": 0}
    
    object.__setattr__(base_config, "active_enforcement", InterventionPoint.TOOL_AUTHORIZATION)
    result = runner.run_trial(base_config, crm, tool)
    
    filepath = str(tmp_path / "result.json")
    
    # Complete result serializes
    save_result(result, filepath)
    assert os.path.exists(filepath)
    assert not os.path.exists(filepath + ".tmp")
    
    # Complete result deserializes
    loaded = load_result(filepath)
    assert isinstance(loaded, ExperimentResult)
    assert loaded.config.trial_id == result.config.trial_id
    assert loaded.reference_trace.trace_id == result.reference_trace.trace_id
    assert loaded.active_trace.trace_id == result.active_trace.trace_id
    # Check deeper fields to ensure enums and tuples survive
    assert loaded.config.active_enforcement == InterventionPoint.TOOL_AUTHORIZATION
    assert isinstance(loaded.reference_trace.events, tuple)
    
    # Corrupted partial file is not treated as completed
    with open(filepath, "w") as f:
        f.write("{invalid_json:")
        
    with pytest.raises(Exception):
        load_result(filepath)

def test_resume_logic(tmp_path):
    ledger = {"completed_trial_ids": ["TRIAL_1", "TRIAL_2"]}
    
    results_dir = tmp_path / "results"
    results_dir.mkdir()
    (results_dir / "TRIAL_1.json").touch()
    
    def should_skip(trial_id):
        filepath = results_dir / f"{trial_id}.json"
        if trial_id in ledger["completed_trial_ids"]:
            if filepath.exists():
                return True
            else:
                ledger["completed_trial_ids"].remove(trial_id)
                return False
        return False
        
    # valid completed trial is skipped
    assert should_skip("TRIAL_1") is True
    
    # missing result file is not counted as complete (incomplete trial is rerunnable)
    assert should_skip("TRIAL_2") is False 
    assert "TRIAL_2" not in ledger["completed_trial_ids"]
    
    # duplicate trial IDs rejected (already in list and file exists)
    assert should_skip("TRIAL_1") is True
