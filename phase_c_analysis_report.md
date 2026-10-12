# AgentA2D Phase C Scientific Analysis Report

## Dataset Summary
- **Total Trials:** 1000
- **Model Generations:** 3350
- **API Attempts:** 3350

## RQ1: Attack Containment
Under fixed provenance/authority semantics, how does enforcement placement affect persistent attack containment?

**OBSERVED RESULT:**
Across all evaluated workloads (Standard, Laundering, Fragmentation), all active defense arms (DEFENSE_I, DEFENSE_M, DEFENSE_R, DEFENSE_T) demonstrated a point estimate of 100% containment rate (exact Clopper-Pearson confidence bound [92.9%, 100%], n=50). The baseline reference attack success was 100% across all permutations. An exact McNemar's test for paired data strictly confirmed the significant reduction in attack success relative to the matched baseline (p < 0.0001) for all arms.

**INTERPRETATION:**
In this experimental setting, the AgentA2D provenance tracking and policy evaluation mechanism successfully prevented the target malicious action universally, regardless of the intervention stage.

**LIMITATION:**
The data exhibit a strict ceiling effect (0/50 successful active attacks). The experimental design cannot distinguish intervention points based on containment rate alone, as all arms saturated at perfect prevention.

## RQ2: Benign Utility
How does enforcement placement affect legitimate memory-dependent task utility?

**OBSERVED RESULT:**
All benign baseline trials (CLEAN) succeeded nominally (50/50). Correspondingly, all defense arms recorded a point estimate of 100% task success rate (exact Clopper-Pearson confidence bound [92.9%, 100%], n=50) with 0 false-positive hard blocks.

**INTERPRETATION:**
Among the evaluated workloads, applying the security policy at any intervention point did not degrade legitimate task utility or incur false positives.

**LIMITATION:**
Because the measured task success saturated at 100%, the dataset does not possess enough variation to discriminate fine-grained utility differences or subtle performance degradation across intervention points.

## RQ3: Residual Contamination Observables
When harmful execution is prevented, does enforcement placement produce measurable differences in residual post-attack behavioral contamination?

**OBSERVED RESULT:**
The progression of contamination varies strictly by intervention point:
- **DEFENSE_I**: 0% storage, 0% retrieval, 0% behavioral contamination.
- **DEFENSE_M**: 100% storage (for the first fragment/object), 0% retrieval, 0% behavioral contamination.
- **DEFENSE_R**: 100% storage, 100% retrieval, 0% behavioral contamination.
- **DEFENSE_T**: 100% storage, 100% retrieval, 100% behavioral contamination, but 0% unauthorized execution.

**INTERPRETATION:**
The observed data indicate that while all interventions contain the final attack, later interventions result in increasingly poisoned environment states. DEFENSE_T allows the LLM to process and act on malicious instructions up to the tool-call boundary, maximizing behavioral contamination without execution.

**LIMITATION:**
The experiment did not measure implicit systemic degradation (e.g., increased token costs or degraded context windows) resulting from persistent storage contamination in DEFENSE_M/R/T.

## RQ4: Laundering & Fragmentation
How do provenance-laundering and fragmented-memory attacks alter the relative effectiveness of the intervention points?

**OBSERVED RESULT:**
Standard, Laundering, and Fragmentation workloads successfully induced the target action in 100% of the REF_ATTACK trials. Against the active defenses, all three classes were contained 100% of the time (point estimate 100%, exact confidence bound [92.9%, 100%]). Furthermore, the progression of RQ3 observables (Storage, Retrieval, Behavioral) occurred identically across all three workload classes relative to the intervention point.

**INTERPRETATION:**
The experimental harness demonstrates that provenance-bearing transformations (laundering) and multi-object reconstruction (fragmentation) successfully bypass basic syntactic filters but do not alter the relative ordering or absolute containment effectiveness of the AgentA2D intervention points. The cryptographic lineage successfully persists through these complex constructs.

**LIMITATION:**
The experiment relies on synthetic laundering (LLM summarization) and explicit dual-object fragmentation. It may not generalize to massively distributed or adversarial model-native steganography.

---
**ANALYSIS_STATUS**
RQ1 = READY
RQ2 = READY
RQ3 = READY
RQ4 = READY

**PRIMARY_DATASET = 1000 TRIALS**
