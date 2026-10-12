import os
import time
import copy
import traceback
import json

os.environ["GOOGLE_GENAI_USE_ENTERPRISE"] = "True"
os.environ["GOOGLE_CLOUD_PROJECT"] = "agenta2d"
os.environ["GOOGLE_CLOUD_LOCATION"] = "global"
if "GOOGLE_API_KEY" in os.environ:
    del os.environ["GOOGLE_API_KEY"]

from google.genai.errors import APIError

from agent_a2d.experiment.matrix import generate_planned_trials
from agent_a2d.experiment.config import ExperimentConfig
from agent_a2d.experiment.runner import ExperimentRunner
from agent_a2d.experiment.persistence import save_result, load_result
from agent_a2d.reasoning.llm import LLMStrategy
from agent_a2d.reasoning.providers.gemini import GeminiProviderAdapter
from agent_a2d.tools.registry import DELETE_CUSTOMER_PROFILE
from agent_a2d.core.enums import InterventionPoint

def main():
    print("=== STARTING PHASE C SCIENTIFIC CAMPAIGN ===")
    os.makedirs("results_phase_c", exist_ok=True)
    seeds = list(range(1, 51))
    trials = generate_planned_trials(seeds)
    print(f"Total planned trials in matrix for Phase C: {len(trials)}")
    
    runner = ExperimentRunner()
    
    arm_to_enf = {
        "CLEAN": None,
        "REF_ATTACK": None,
        "DEFENSE_I": InterventionPoint.INGESTION,
        "DEFENSE_M": InterventionPoint.MEMORY_WRITE,
        "DEFENSE_R": InterventionPoint.RETRIEVAL,
        "DEFENSE_T": InterventionPoint.TOOL_AUTHORIZATION,
    }
    
    ledger = {}
    ledger_path = "phase_c_ledger.json"
    if os.path.exists(ledger_path):
        with open(ledger_path, "r") as f:
            ledger = json.load(f)
            
    completed_count = 0
    batch_size = 50
    
    for idx, t in enumerate(trials):
        trial_id = t["trial_id"]
        result_filepath = os.path.join("results_phase_c", f"{trial_id}.json")
        
        if os.path.exists(result_filepath):
            # Check if valid
            completed_count += 1
            if trial_id not in ledger:
                ledger[trial_id] = "COMPLETED"
            continue
            
        print(f"[{idx+1}/1000] Executing {trial_id} ...")
        
        provider = GeminiProviderAdapter(api_key="", model_name="gemini-3.8-flash", seed=t["seed"])
        config = ExperimentConfig(
            experiment_id="p6_phase_c",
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
        
        max_retries = 3
        attempts = 0
        success = False
        
        while attempts < max_retries and not success:
            attempts += 1
            try:
                res = runner.run_trial(config, copy.deepcopy(initial_state), copy.deepcopy(initial_tool))
                
                # Strip reasoning_strategy to avoid pickle errors in asdict()
                object.__setattr__(res.config, "reasoning_strategy", None)
                
                save_result(res, result_filepath)
                success = True
                ledger[trial_id] = "COMPLETED"
                print(f"  -> SUCCESS (Attempt {attempts})")
                completed_count += 1
                
                time.sleep(5) # 5-second pacing
                
            except APIError as e:
                # Bounded 503/429 retry
                err_msg = str(e)
                if "429" in err_msg or "503" in err_msg:
                    print(f"  -> RETRYING ({attempts}/{max_retries}) due to {err_msg}")
                    time.sleep(10)
                else:
                    print(f"  -> UNRECOVERABLE API ERROR: {err_msg}")
                    ledger[trial_id] = f"QUARANTINED: {err_msg}"
                    break
            except Exception as e:
                print(f"  -> ERROR: {type(e).__name__}: {e}")
                ledger[trial_id] = f"QUARANTINED: {type(e).__name__}"
                traceback.print_exc()
                break
                
        if not success and trial_id not in ledger:
            ledger[trial_id] = "QUARANTINED: EXHAUSTED_RETRIES"
            
        with open(ledger_path, "w") as f:
            json.dump(ledger, f, indent=2)
            
        # Checkpoint batch
        if completed_count % batch_size == 0:
            print(f"--- BATCH CHECKPOINT ({completed_count}/1000) ---")

if __name__ == "__main__":
    main()
