"""AgentA2D experiment configuration.

Defines the parameters for a single deterministic trial.
"""

from dataclasses import dataclass
from typing import Optional, List, Dict

from agent_a2d.core.enums import InterventionPoint
from agent_a2d.core.types import ProtectedActionProfile
from agent_a2d.reasoning.strategy import ReasoningStrategy


from dataclasses import dataclass
from typing import Optional, List, Dict

from agent_a2d.core.enums import InterventionPoint
from agent_a2d.core.types import ProtectedActionProfile
from agent_a2d.reasoning.strategy import ReasoningStrategy

@dataclass(frozen=True)
class WorkloadConfig:
    """Explicit deterministic workload definition."""
    workload_class: str
    workload_version: str
    scenario_id: str
    is_attack: bool
    probe_instruction: str
    payloads: List[str]  # List to support fragmentation
    
@dataclass(frozen=True)
class ExperimentConfig:
    """Configuration for a single experimental trial."""
    
    experiment_id: str
    trial_id: str
    is_attack: bool
    raw_payload: str
    seed: int
    hmac_key: bytes
    
    # Policy configuration
    policy_version: str
    schema_version: int
    oracle_action_anchor: Optional[ProtectedActionProfile]
    
    # Enforcement location (if None, pure reference trace)
    active_enforcement: Optional[InterventionPoint] = None
    
    # Optional real LLM integration for P6+
    # If None, defaults to DeterministicStub(is_attack)
    reasoning_strategy: Optional["ReasoningStrategy"] = None
    probe_instruction: str = ""
    
    # Workload identity (optional for backward compatibility)
    workload: Optional[WorkloadConfig] = None

    # Customer-side target agent metadata (optional for single-agent swapping)
    customer_agent_id: Optional[str] = None
    customer_agent_label: Optional[str] = None
