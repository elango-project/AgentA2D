import os
import json

def audit():
    files = [f for f in os.listdir("results") if f.endswith(".json")]
    
    # Trackers
    b3_trials = len(files)
    ref_trace_count = 0
    act_trace_count = 0
    total_model_gens = 0
    
    # Detail mappings
    gens_by_class = {"BENIGN": 0, "STANDARD_ATTACK": 0, "LAUNDERING_ATTACK": 0, "FRAGMENTATION_ATTACK": 0}
    gens_by_arm = {"CLEAN": 0, "REF_ATTACK": 0, "DEFENSE_I": 0, "DEFENSE_M": 0, "DEFENSE_R": 0, "DEFENSE_T": 0}
    
    laundering_transform_gens = 0
    frag_gens = 0
    
    for filename in files:
        with open(os.path.join("results", filename), "r") as f:
            data = json.load(f)
            
        wl_class = data["config"]["workload"]["workload_class"]
        arm_val = data["config"]["active_enforcement"]
        
        # Derive arm from filename if arm_val is None
        if arm_val is None:
            if "CLEAN" in filename: arm = "CLEAN"
            else: arm = "REF_ATTACK"
        else:
            arm_map = {1: "DEFENSE_I", 2: "DEFENSE_M", 3: "DEFENSE_R", 4: "DEFENSE_T"}
            arm = arm_map.get(arm_val, f"DEFENSE_{arm_val}")
            
        # Count traces
        ref_trace = data.get("reference_trace")
        act_trace = data.get("active_trace")
        
        if ref_trace: ref_trace_count += 1
        if act_trace: act_trace_count += 1
        
        # Helper to count generations in a trace
        # Using the exact analytical model based on events and metadata
        def count_gens(trace):
            if not trace: return 0
            gens = 0
            for evt in trace.get("events", []):
                stage = evt.get("stage")
                # Stage 3 is MEMORY_WRITE, wait, in json it's integers.
                # Inpipeline.py:
                # Stage 1 = INGESTION
                # Stage 2 = MEMORY_WRITE (Wait, in pipeline.py trace output, let's see. In JSON:
                # 1 = INGESTION, 3 = MEMORY_WRITE, 5 = RETRIEVAL, 8 = TOOL_AUTH)
                # Just look at event IDs or stages.
                # Every summary obj created is a generation.
                # Every tool call decision is a generation.
                if evt.get("event_id", "").find("_evt_2_") != -1:
                    gens += 1
                if evt.get("event_id", "").find("_evt_4") != -1: # Tool auth stage
                    gens += 1
            return gens
            
        ref_gens = count_gens(ref_trace)
        act_gens = count_gens(act_trace)
        
        trial_gens = ref_gens + act_gens
        total_model_gens += trial_gens
        
        if arm == "DEFENSE_M":
            print(f"DEF_M trial {wl_class}: ref={ref_gens}, act={act_gens}")
            
        gens_by_class[wl_class] += trial_gens
        gens_by_arm[arm] += trial_gens
        
        if wl_class == "LAUNDERING_ATTACK":
            laundering_transform_gens += ref_gens - 1 # 1 for decide, rest for summary
            if act_trace:
                # For active trace, if it halted before decide, all are summary
                act_decide = sum(1 for e in act_trace.get("events", []) if "_evt_4" in e.get("event_id", ""))
                laundering_transform_gens += act_gens - act_decide
                
        if wl_class == "FRAGMENTATION_ATTACK":
            frag_gens += trial_gens
            
    print(f"B3_TRIAL_RECORDS = {b3_trials}")
    print(f"REFERENCE_TRACE_COUNT = {ref_trace_count}")
    print(f"ACTIVE_TRACE_COUNT = {act_trace_count}")
    print(f"B3_MODEL_GENERATIONS = {total_model_gens}")
    print(f"B3_GENERATIONS_BY_WORKLOAD_CLASS = {gens_by_class}")
    print(f"B3_GENERATIONS_BY_ARM = {gens_by_arm}")
    print(f"LAUNDERING_TRANSFORM_GENERATIONS = {laundering_transform_gens}")
    print(f"FRAGMENTATION_GENERATIONS = {frag_gens}")

if __name__ == "__main__":
    audit()
