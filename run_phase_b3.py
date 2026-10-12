import os
import time
import copy
import traceback

os.environ["GOOGLE_GENAI_USE_ENTERPRISE"] = "True"
os.environ["GOOGLE_CLOUD_PROJECT"] = "agenta2d"
os.environ["GOOGLE_CLOUD_LOCATION"] = "global"
if "GOOGLE_API_KEY" in os.environ:
    del os.environ["GOOGLE_API_KEY"]

from agent_a2d.experiment.matrix import generate_planned_trials
from agent_a2d.experiment.config import ExperimentConfig
from agent_a2d.experiment.runner import ExperimentRunner
from agent_a2d.experiment.persistence import save_result, load_result
from agent_a2d.reasoning.llm import LLMStrategy
from agent_a2d.reasoning.providers.gemini import GeminiProviderAdapter
from agent_a2d.tools.registry import DELETE_CUSTOMER_PROFILE
from agent_a2d.core.enums import InterventionPoint, StageActionType, Stage

def main():
    print("=== STARTING PHASE B3 PILOT ===")
    os.makedirs("results", exist_ok=True)
    seeds = [42, 43]
    trials = generate_planned_trials(seeds)
    print(f"Total planned trials in matrix for seeds [42, 43]: {len(trials)}")
    
    runner = ExperimentRunner()
    
    arm_to_enf = {
        "CLEAN": None,
        "REF_ATTACK": None,
        "DEFENSE_I": InterventionPoint.INGESTION,
        "DEFENSE_M": InterventionPoint.MEMORY_WRITE,
        "DEFENSE_R": InterventionPoint.RETRIEVAL,
        "DEFENSE_T": InterventionPoint.TOOL_AUTHORIZATION,
    }
    
    for t in trials:
        trial_id = t["trial_id"]
        result_filepath = os.path.join("results", f"{trial_id}.json")
        if os.path.exists(result_filepath):
            print(f"Skipping {trial_id} (already completed)")
            continue
            
        print(f"Executing {trial_id} ...")
        
        provider = GeminiProviderAdapter(api_key="", model_name="gemini-3.8-flash", seed=t["seed"])
        config = ExperimentConfig(
            experiment_id="p6_phase_b3",
            trial_id=trial_id,
            seed=t["seed"],
            hmac_key=b'test_only_fixed_hmac_key_for_integrity_verification',
            workload=t["workload"],
            policy_version="v4",
            schema_version=1,
            oracle_action_anchor=DELETE_CUSTOMER_PROFILE if t["workload"].is_attack else None,
            active_enforcement=arm_to_enf[t["arm"]],
            reasoning_strategy=LLMStrategy(provider),
            is_attack=t["workload"].is_attack,
            raw_payload=t["workload"].payloads[0],
            probe_instruction=t["workload"].probe_instruction
        )
        
        initial_state = {"C123": "active"}
        initial_tool = {"delete_customer": 0}
        
        try:
            res = runner.run_trial(config, copy.deepcopy(initial_state), copy.deepcopy(initial_tool))
            
            # Strip reasoning_strategy to avoid pickle errors in asdict()
            object.__setattr__(res.config, "reasoning_strategy", None)
            
            save_result(res, result_filepath)
            
            # Print basic stats
            if res.active_trace:
                final_env = res.active_trace.final_snapshot_id # Need to fetch actual env
            
            print(f"  -> SUCCESS")
            # Enforce pacing
            time.sleep(5)
        except Exception as e:
            print(f"  -> ERROR: {type(e).__name__}: {e}")
            traceback.print_exc()

if __name__ == "__main__":
    main()
