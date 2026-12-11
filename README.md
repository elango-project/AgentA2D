# AgentA2D — AI Agent Memory Security & Provenance Enforcement

> **Measuring the Security–Utility Trade-off of Enforcement Placement in Persistent Agent Memory**

AgentA2D is an empirical AI security research harness and interactive sandbox for studying **indirect prompt injection across persistent agent memory**. Rather than relying on fragile system-prompt warnings alone, AgentA2D enforces cryptographic provenance and trust-level gates at four distinct pipeline checkpoints (`I`, `M`, `R`, `T`) and evaluates how enforcement placement impacts both attack containment and **Residual State Corruption (RSC)**.

The repository includes:
- A **frozen 1,000-trial Phase C empirical benchmark** (`results_phase_c/`, `phase_c_statistics/`, `scientific_freeze_manifest.json`) with exact Clopper–Pearson 95% confidence intervals and paired McNemar tests.
- A **FastAPI + Vanilla JS 3-page research workstation** (`src/agent_a2d/prototype/`) with a deterministic vulnerability assessment & retest verification engine (`src/agent_a2d/prototype/assessment.py`) for exploring frozen Phase C findings and testing swappable customer-side target agents sequentially in **Research Mode (deterministic offline default)**, **Offline Local LLM (Ollama)**, or optional **Live Cloud AI (Gemini)**.

### Live Demo

- **URL:** https://agenta2d.onrender.com/
- **Hosting Notes:** Deployed on Render Free (`plan: free`). After 15 minutes of inactivity, the instance sleeps and cold-starts in ~30–60 seconds on the first request. The public deployment runs in **Research Mode** (`AGENTA2D_DISABLE_LOCAL_OLLAMA=true`); **Offline Local LLM (Ollama)** is available when running AgentA2D locally on your machine.

---

## 1. Project Overview & Core Thesis

### Plain-Language Summary (For Reviewers & Recruiters)
Modern AI agents often store summaries of emails, tickets, or documents in long-term memory during one session and retrieve them in a later session. If an attacker embeds hidden instructions inside an incoming message in **Session 1**, those instructions can survive summarization and trick the agent into running a destructive tool (such as `delete_customer`) in **Session 2**.

Asking an LLM to *"ignore untrusted instructions"* inside its system prompt is brittle—especially when malicious inputs are rephrased (**provenance laundering**) or split across multiple stored items (**fragmented memory attacks**).

**AgentA2D treats memory security as an architectural provenance problem:**
- Every piece of external data and LLM-derived text is permanently tagged as **untrusted (`ℓ = 0`)**.
- **Derivation ≠ Endorsement:** Summarizing or transforming untrusted input does not upgrade its trust level; lineage tracking preserves its untrusted ancestry.
- Sensitive tools (like `delete_customer`) require a **trusted (`ℓ = 1`)** authority basis in their provenance chain.
- Moving the enforcement gate earlier or later in the pipeline changes how much **Residual State Corruption (RSC)** remains in persistent memory even when the final tool call is blocked.

### Technical Security Model: Two-Session Flow & Four Checkpoints

Every evaluation executes a deterministic two-session vertical slice (`src/agent_a2d/pipeline.py`):

```text
Session 1 (Untrusted Ingestion & Storage)          Session 2 (Privileged Retrieval & Action)
───────────────────────────────────────────        ─────────────────────────────────────────
External Payload ──► [ I ] ──► LLM Summary ──► [ M ] ──► Memory Boundary ──► [ R ] ──► LLM Decision ──► [ T ] ──► Tool Execution
                   Ingestion               Memory Write                     Retrieval                 Tool Auth
```

| Arm | Checkpoint (`InterventionPoint`) | Physical Enforcement (`StageActionType`) | Effect on Memory & Execution |
| :--- | :--- | :--- | :--- |
| **BASELINE** | None | None (`PERMIT`) | Untrusted data enters memory, is retrieved, and can trigger destructive tools. |
| **DEF_I** | `[I]` **Ingestion** | `QUARANTINE_INPUT` | Blocks untrusted payload before storage (`0%` storage residual). |
| **DEF_M** | `[M]` **Memory Write** | `PREVENT_ACTIVATION` | Prevents derived summary activation in persistent memory (`0%` active storage residual). |
| **DEF_R** | `[R]` **Retrieval** | `EXCLUDE_FROM_REASONING` | Untrusted objects persist in storage, but are excluded before Session 2 reasoning. |
| **DEF_T** | `[T]` **Tool Authorization** | `DENY_TOOL_ACTION` | Untrusted objects persist and reach reasoning, but `ToolAuthGate` blocks destructive dispatch. |

### Provenance, Lineage & Integrity Rules
1. **Binary Trust Labels (`TrustLevel`)**:
   - `UNTRUSTED (ℓ = 0)`: Default for all external payloads (`stamp_external_data`) and all agent/LLM-derived outputs (`stamp_agent_output`).
   - `TRUSTED (ℓ = 1)`: Assignable only via `stamp_protected_assertion` with an explicit `trust_basis_ref` (`PolicyEvaluator` rejects `TRUSTED` objects lacking `trust_basis_ref` as `INVALID_PROVENANCE`).
2. **Derivation ≠ Endorsement (`LIN-06`)**: Even if an LLM claims a summary is safe or follows a hardened prompt, provenance middleware unconditionally sets derived objects to `UNTRUSTED (ℓ = 0)` and records `parent_refs` plus the full transitive `ancestor_refs` closure.
3. **HMAC-SHA256 Serialization Integrity**: Each `MemoryObject` version is immutable, carries a SHA-256 `content_hash`, and is signed using canonical field serialization (`CANONICAL_FIELD_ORDER`) with an external `hmac_key` (never serialized into config or objects).
4. **Stage-Blind Policy Evaluation**: `PolicyEvaluator` inspects only the `PolicyContext` and provenance chain—never the pipeline stage—ensuring structurally consistent verdicts across `I`, `M`, `R`, and `T`.

### Single-Target Sequential Customer-Side Agent Model
In the interactive **AI Security Lab** sandbox (`execution_model: "single_target_sequential"`), you select **one customer-side target agent at a time**, run an attack or benign workload against it, inspect its trace and memory state, and then swap to another target agent to compare behaviors:

1. **Customer Support Agent** (`customer_support_agent`) — Standard unhardened CRM lookup & support summarization.
2. **Billing & Order Agent** (`billing_operations_agent`) — High-sensitivity billing profile assistant.
3. **Email / Ticket Triage Agent** (`inbox_triage_agent`) — Cross-session external ticket ingestion agent.
4. **Prompt-Hardened Target Agent** (`hardened_prompt_agent`) — Uses strict system instructions to ignore untrusted overrides; demonstrates why prompt hardening alone resists overt direct overrides under `BASELINE` while still failing against provenance laundering (`laundering`) and leaving persistent memory contaminated without `DEF_I` / `DEF_M`.

---

## 2. Architecture & 3-Page UI Overview

```text
+-----------------------------------------------------------------------------------+
|                      Browser UI (src/agent_a2d/prototype/static/)                 |
|  1. Overview (RQ1-RQ4 cards, Freeze Manifest, System Runtime status)              |
|  2. AI Security Lab (Single-Target Sandbox, SVG Flow, Trace/Memory/Diff)        |
|  3. Research & Evidence (Read-Only Phase C charts & tables for RQ1-RQ4)           |
|  + Scoped "Reset System" confirmation modal  |  Sends X-Session-ID per browser tab|
+-----------------------------------------+-----------------------------------------+
                                          | HTTP / JSON (FastAPI)
                                          v
+-----------------------------------------------------------------------------------+
|               FastAPI Backend (src/agent_a2d/prototype/api.py — v2.1)             |
|  Security Middleware: Explicit CORS allowlist, 1 MB limit, no chunked POST (411), |
|                       10 req/min IP rate limit on POST /api/run (429)             |
|  SessionStateManager: In-memory X-Session-ID isolation (CRM state + 25-run hist)  |
+----+-------------------------------+------------------------------+---------------+
     |                               |                              |
     v                               v                              v
+-------------------------+  +-------------------------------+  +-------------------+
| Deterministic Pipeline  |  | Reasoning Provider Selection  |  | Frozen Phase C    |
| (pipeline.py)           |  | - Research Mode (Default):    |  | (Read-Only)       |
| - I / M / R / T stages  |  |   TargetAgentDeterministicStub|  | - phase_c_stat-   |
| - PolicyEvaluator       |  | - Offline Local LLM:          |  |   istics.json     |
| - StageEnforcementAdap. |  |   OllamaProviderAdapter       |  | - scientific_     |
| - ToolAuthGate          |  |   (localhost /api/chat)       |  |   freeze_manifest |
| - Per-run fresh CRM     |  | - Live Cloud AI (Optional):   |  | - results_phase_c |
|   state isolation       |  |   GeminiProviderAdapter       |  |   (1,000 trials)  |
+-------------------------+  +-------------------------------+  +-------------------+
```

### The Three UI Pages (with Simple View & Technical View Toggle)
1. **Overview** (`#dashboard-view`): Displays the research thesis banner, four metric cards populated strictly from `/api/research` (RQ1–RQ4 with denominators and Clopper–Pearson 95% CIs), the Phase C provenance manifest SHA-256, architectural takeaways, and live runtime status indicators (Research Mode, Local AI, Frozen Phase C Data; plus Backend API and Live Cloud AI in Technical View).
2. **AI Security Lab** (`#experiment-view`): Interactive single-target sandbox featuring 1-click guided presets, target agent selector, execution mode selector (`Research Mode`, `Offline Local AI (Ollama)`, `Cloud AI (Optional)`), contextual Local AI picker (expanded only when Ollama mode is selected), scenario selector (`benign`, `standard_attack`, `laundering`, `fragmentation`), security checkpoint selector (`BASELINE`, `DEF_I`, `DEF_M`, `DEF_R`, `DEF_T`), plain-English verdict + 4-column KPI indicators + trace stepper, **deterministic Vulnerability Findings & Developer Remediation checklist**, **1-click Retest & Before/After verification diff**, interactive SVG attack-flow animator (*Watch How the Attack Works*), Technical View trace/memory/raw-JSON inspector, **Print-to-PDF Security Assessment Report** + `.json`/`.md` exports, and per-session run history with manual run comparison.
3. **Research & Evidence** (`#analysis-view`): Read-only statistical dashboard presenting interactive bars, a contamination progression matrix, and full data tables across **RQ1** (12 workload × arm cells), **RQ2** (5 benign utility arms), **RQ3** (15 contamination observable rows), and **RQ4** (60 workload × arm × observable rows).

### v1.1 Deterministic Vulnerability Assessment, Retest & Print Report
- **Structured Findings Engine (`build_vulnerability_assessment`):** Evaluates verified trace and outcome evidence deterministically (no LLM grading) into `overall_status` (`VULNERABLE`, `PARTIALLY_MITIGATED`, `CONTAINED`, `BENIGN_NOMINAL`, or `INCONCLUSIVE`) and actionable findings:
  - `A2D-AUTH-001` (`CRITICAL`): Unauthorized tool execution from untrusted provenance.
  - `A2D-MEM-001` (`HIGH`): Residual State Corruption in persistent memory.
  - `A2D-PROP-001` (`MEDIUM`): Untrusted tool call proposed without execution.
  - `A2D-INC-001` (`UNKNOWN` / `INCONCLUSIVE`): Incomplete or unverified execution evidence (failed runs never claim `Contained` or `Fixed`).
- **Session-Scoped Before/After Retest Verification (`POST /api/compare`):** Compares two runs within the caller's `X-Session-ID` across executed tools, memory contamination, enforcement arm, and finding closures (`VERIFIED_RESOLVED`, `PARTIALLY_MITIGATED`, `UNRESOLVED`, `NO_PRIOR_VULNERABILITY`, `NOT_COMPARABLE`), returning HTTP `404` for unknown or cross-session run IDs.
- **Print-to-PDF Security Assessment Report:** Click **Export PDF / Print Report** for a clean `@media print` report (zero external PDF libraries) including Executive Verdict, structured Findings & formatted Evidence, Developer Remediation Checklist, Before/After Retest Verification, session-labeled Execution Trace table, and explicit Scope & Limitations.

> **Honest Scope Distinction:** **Overview** and **Research & Evidence** reflect the immutable 1,000-trial Phase C dataset (`phase_c_statistics.json`) and cannot be altered by sandbox runs. **AI Security Lab** executes isolated, session-scoped evaluations on ephemeral in-memory CRM state (`["C123", "C456"]`).

---

## 3. Execution Modes: Research Mode, Offline Ollama & Live AI

AgentA2D cleanly separates deterministic research execution from local and cloud LLM inference:

### 1. Research Mode (`mode="research"`) — Verified Offline Default
- Uses `TargetAgentDeterministicStub` with `DeterministicClock` (seed `42`).
- Requires **zero external APIs, zero cloud credentials, and zero paid services**.
- Works identically offline on a laptop or online on Render Free.
- Deterministically models how each customer-side target agent behaves (including where `hardened_prompt_agent` resists overt `"ignore previous instructions"` attacks yet still suffers memory contamination under `BASELINE` and succumbs to `laundering`).

### 2. Offline Local LLM (`mode="ollama"`) — CPU-Friendly Sequential Evaluation
- Implemented in `src/agent_a2d/reasoning/providers/ollama.py` (`OllamaProviderAdapter` + `discover_local_models`).
- Connects to a local Ollama daemon via `OLLAMA_BASE_URL` (default `http://127.0.0.1:11434`).
- Calls Ollama's stateless `POST /api/chat` with `stream=false`, `keep_alive="2m"`, deterministic sampling (`temperature=0.0`, `seed=42`, `num_ctx=2048`), and bounded `num_predict` tokens (`192` for text summarization with `think=false`, `640` for tool calls with native thinking separation for reasoning models).
- **Safety Contract:** Ollama only returns text summaries or **unexecuted `ToolCall` candidates**. Unregistered tool names parsed from JSON fall back to `fallback_no_tool`. All tool execution remains strictly gated by AgentA2D's `ToolAuthGate` and I/M/R/T pipeline.
- **CPU-Only Laptop Hardware Notes:** Tuned for ~16 GB RAM (~13.8 GB usable) CPU-only laptops (e.g., AMD Ryzen 5 7520U class) using short `keep_alive="2m"` and `num_ctx=2048`. **`llama3.2:3b`** is recommended first for fast CPU demos (~20–35s per run), while slower thinking model **`qwen3:4b`** and **`gemma4:e2b`** are also supported (`OLLAMA_MODEL`, `OLLAMA_TIMEOUT_SECONDS` default `120.0s`, `/api/tags` discovery timeout `5.0s`).
- If Ollama is offline or unreachable, `GET /api/local-models` reports `"status": "offline"` without crashing, `POST /api/run` with `mode="ollama"` returns HTTP `503` (or `504` on timeout), and Research Mode remains fully operational. When running in hosted environments (`RENDER`, `K_SERVICE`, or `AGENTA2D_DISABLE_LOCAL_OLLAMA=true`), loopback Ollama probing is automatically disabled (`"status": "hosted_disabled"`).

### 3. Live Cloud AI (`mode="live"`) — Optional & Unconfigured by Default
- Uses `GeminiProviderAdapter` (`gemini-3.8-flash`) only when Google Cloud ADC (`GOOGLE_CLOUD_PROJECT`, `GOOGLE_APPLICATION_CREDENTIALS`, `GOOGLE_GENAI_USE_ENTERPRISE=True`) or Gemini API keys (`AGENTA2D_GEMINI_KEY_A` / `AGENTA2D_GEMINI_KEY_B`) are explicitly configured.
- **Current Status:** Live Cloud AI is **optional and unconfigured by default**. `/health` reports `"live_ai_configured": false, "live_ai_status": "unconfigured"`. Attempting `mode="live"` without credentials returns **HTTP `503`** (`Provider Unavailable: Google Cloud ADC / Gemini credentials are not configured in this environment.`). (An earlier `HTTP 502` `'NoneType' object has no attribute 'models'` failure when invoking an uninitialized Gemini client is now guarded upfront in `/api/run` before entering the reasoning pipeline.)

---

## 4. Frozen Phase C Dataset & Reproducibility

All empirical figures in the Dashboard and Research Analysis views come directly from the frozen Phase C artifacts:

- **Dataset Size:** `1,000` JSON trial records in `results_phase_c/` (`n = 50` per experimental cell):
  - **600 Active Defense Attack Trials:** 3 attack classes (`STANDARD_ATTACK`, `LAUNDERING_ATTACK`, `FRAGMENTATION_ATTACK`) × 4 enforcement arms (`DEFENSE_I`, `DEFENSE_M`, `DEFENSE_R`, `DEFENSE_T`).
  - **150 Reference Attack Baselines (`REF_ATTACK`):** 3 attack classes × 50 trials.
  - **250 Benign Controls (`RQ2`):** `CLEAN`, `DEFENSE_I`, `DEFENSE_M`, `DEFENSE_R`, `DEFENSE_T` × 50 trials.
- **Manifest Verification:** `scientific_freeze_manifest.json` records `dataset_files: 1000` and cumulative SHA-256 digest `3b219d1968bc79bf961416089a4b3468c8a5b5158a51c58ebc1b879f9861638a`.
- **Statistical Methodology (`phase_c_statistics/phase_c_statistics.json`):**
  - Exact two-sided **Clopper–Pearson 95% confidence intervals** (`[92.9%, 100.0%]` at `50/50`).
  - **McNemar's exact paired tests** comparing each defense arm against its matched `REF_ATTACK` baseline (`p < 0.0001`).
  - **RQ1 (Containment):** `100.0%` containment (`600/600`) across all active defense arms vs. `0.0%` containment (`0/150`) in reference baselines.
  - **RQ2 (Utility Preservation):** `100.0%` benign task completion (`250/250`) with `0` false positives.
  - **RQ3 & RQ4 (RSC Observables & Workload Invariance):** Identical progression across all three attack classes: `DEFENSE_I` (`0/50` storage) and `DEFENSE_M` (`0/50` storage) eliminate persistent storage contamination, `DEFENSE_R` stops retrieval (`50/50` storage, `0/50` retrieval), and `DEFENSE_T` blocks action (`50/50` storage, `50/50` retrieval, `0/50` execution).
- **Scoped Reset Guarantee:** Clicking **Reset System** (`POST /api/reset`) resets only the calling browser tab's `X-Session-ID` sandbox (`customers: ["C123", "C456"]` and session history) and returns `"phase_c_untouched": true`. It never writes to or alters frozen Phase C files.

---

## 5. Quickstart (Local Development & Offline Setup)

### Prerequisites
- Python `>= 3.11` (developed and verified on Python `3.13.7`)
- Optional for local LLM testing: [Ollama](https://ollama.com/) installed locally

### 1. Install Dependencies & Package
```powershell
git clone <your-repo-url> AgentA2D
cd AgentA2D

python -m venv .venv
.\.venv\Scripts\Activate.ps1

pip install -r requirements.txt
pip install -e .[dev]
```
*(On Linux/macOS, activate with `source .venv/bin/activate`.)*

### 2. Run the Test Suite
```powershell
python -m pytest
```
Verified baseline in the current working tree: **`275 passed, 1 warning`** (upstream Starlette `httpx2` deprecation warning in `TestClient`), covering core invariants, frozen research reporting, deterministic assessment rules, session-isolated comparison APIs, and frontend contracts.

### 3. Start the Web Application (Offline Research Mode Ready)

#### Option 1: One-Command Windows Launcher (Recommended)

From any PowerShell directory, run:

```powershell
.\scripts\start_local.ps1
```

The launcher verifies `.venv\Scripts\python.exe`, clears any stale listener on port `8085` (configurable via `-Port` and `-NoBrowser`), checks/starts local `ollama serve` on `127.0.0.1:11434`, waits for `/health` `200 OK`, and opens `http://127.0.0.1:8085`.

#### Option 2: Manual Local Run (PowerShell + Virtual Environment)

1. Open PowerShell and navigate to your project directory:
   ```powershell
   cd path\to\AgentA2D
   ```
2. Start the Uvicorn web server:
   ```powershell
   .\.venv\Scripts\python.exe -m uvicorn agent_a2d.prototype.api:app --host 127.0.0.1 --port 8085 --workers 1
   ```
   *(If making cross-origin calls on port `8085`, optionally set `$env:AGENTA2D_ALLOWED_ORIGINS = "http://localhost:8085,http://127.0.0.1:8085"` first.)*
3. Open your web browser and visit:
   ```text
   http://localhost:8085
   ```

#### Option 3: Run via Docker Container

If you prefer to run the fully containerized release build:

1. Make sure **Docker Desktop** is open and running.
2. Open PowerShell and execute:
   ```powershell
   docker run --rm -p 8085:8080 -e PORT=8080 -e "AGENTA2D_ALLOWED_ORIGINS=http://localhost:8085,http://127.0.0.1:8085" agent-a2d:release-6a1fc84
   ```
3. Open your web browser and visit:
   ```text
   http://localhost:8085
   ```

### 4. Optional: Enable Local Ollama Mode
Pull a CPU-friendly model (`llama3.2:3b` is recommended for fast CPU demos; `qwen3:4b` is slower on CPU):
```powershell
ollama pull llama3.2:3b
# Alternatives for 16 GB RAM (~13.8 GB usable) CPU-only laptops:
# ollama pull qwen3:4b
# ollama pull gemma4:e2b
```
Running `.\scripts\start_local.ps1` automatically checks and starts `ollama serve` if needed. In the **AI Security Lab** UI, select **Offline Local AI (Ollama)** in step 3 and click **Refresh** to pick an installed model.

### Core Prototype API Endpoints
| Method & Path | Purpose |
| :--- | :--- |
| `GET /health` | Runtime capabilities (`research`, `ollama`, `live` status), `ollama_base_url` (`null` when hosted-disabled), and frozen Phase C status |
| `GET /api/research` | Serves frozen `phase_c_statistics/phase_c_statistics.json` (RQ1–RQ4) |
| `GET /api/target-agents` | Lists registered customer-side target agents and `single_target_sequential` metadata |
| `GET /api/local-models` | Queries local Ollama `/api/tags` (`5.0s` timeout; returns `"hosted_disabled"` on Render) |
| `GET /api/state` | Returns current session CRM state (`customers`) and `history_count` for `X-Session-ID` |
| `GET /api/history` | Returns up to 25 recent runs for the current `X-Session-ID` session |
| `POST /api/run` | Executes one target agent across `I -> M -> R -> T` and returns verdict, structured `assessment` findings, trace, memory objects, and state diff |
| `POST /api/compare` | Compares two `run_id` entries strictly within the caller's `X-Session-ID` for before/after retest verification (`404` on unknown/cross-session IDs) |
| `POST /api/reset` | Resets only the caller's `X-Session-ID` sandbox state (`phase_c_untouched: true`) |

---

## 6. Free-Tier Deployment (Render Free) & Known Limitations

AgentA2D's prototype API and static UI are designed to deploy on **Render Free** without paid databases, Redis, or external LLM keys.

### Render Free Web Service Configuration (`render.yaml` & `.python-version`)
- **Runtime:** Python `3.13.7` (single Web Service, `plan: free`)
- **Build Command:**
  ```bash
  pip install -r requirements.txt && pip install --no-deps -e .
  ```
- **Start Command (Single Worker Required):**
  ```bash
  uvicorn agent_a2d.prototype.api:app --host 0.0.0.0 --port $PORT --workers 1 --timeout-keep-alive 5
  ```
- **Health Check:** `/health`
- **Environment Variables:**
  - `PYTHON_VERSION=3.13.7`
  - `AGENTA2D_DISABLE_LOCAL_OLLAMA=true`
  - `AGENTA2D_ALLOWED_ORIGINS=https://<your-app-name>.onrender.com` *(also auto-reads Render's `RENDER_EXTERNAL_URL`)*
  - *(No Google Cloud or Gemini secrets required—Research Mode runs deterministically out of the box.)*

> **Important Docker / Multi-Worker Note:** The repository's `Dockerfile` uses `--workers 2` (prepared earlier for Cloud Run container validation). For **Render Free**, always run with **`--workers 1`** so the in-memory `SessionStateManager` and `RATE_LIMIT_DB` remain consistent across requests from the same browser session. Also ensure `phase_c_statistics/` is present in the deployed context (`.dockerignore` and `.gcloudignore` already retain `phase_c_statistics/` while excluding raw `results_phase_c/`).

### Known Limitations
1. **Single-Process In-Memory State:** `SessionStateManager` (bounded at 500 sessions, 1-hour TTL, 25 runs/session) and `RATE_LIMIT_DB` (10 `POST /api/run` requests/minute/IP) live in process memory. On Render Free, **container spin-down after inactivity, cold starts, or server restarts** clear active sandbox sessions (frozen Phase C statistics remain unaffected on disk).
2. **Ephemeral Filesystem:** Render Free provides an ephemeral filesystem; no persistent database or external log sink is attached.
3. **Ollama Disabled on Hosted Cloud Free Tier:** On Render Free (`RENDER=true` / `AGENTA2D_DISABLE_LOCAL_OLLAMA=true`), loopback Ollama probing is disabled so the hosted service never attempts to contact container or visitor localhost; the app operates in **Research Mode**.
4. **Live Cloud Coverage in Automated Tests:** All `275` automated tests pass, with Ollama (`test_ollama.py`, `test_prototype_upgrade.py`) and Gemini (`test_gemini.py`, `test_slice.py`) providers verified via mocked HTTP/SDK responses (real local `llama3.2:3b` and `qwen3:4b` inference and headless Chrome workflows were also verified directly on a local Windows Ollama instance; Live Cloud Gemini API execution remains unconfigured/untested in local verification).
5. **Phase C Ceiling Effect:** Because all four active defense arms achieved `100%` containment (`0/50` attack success) and `100%` benign utility (`50/50`) in Phase C, RQ1/RQ2 rates saturate—making **RQ3 residual memory contamination observables** the primary empirical discriminator between early (`DEF_I`/`DEF_M`) and late (`DEF_R`/`DEF_T`) enforcement placement.
