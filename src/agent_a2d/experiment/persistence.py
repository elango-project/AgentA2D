import json
import dataclasses
import os
import types
from enum import Enum
from typing import Any, Type, get_type_hints, get_origin, get_args, Union

from agent_a2d.experiment.reporting.provenance import canonical_serialize
from agent_a2d.experiment.result import ExperimentResult

def from_dict(cls: Type, data: Any) -> Any:
    if data is None:
        return None
        
    origin = get_origin(cls)
    if origin is not None:
        args = get_args(cls)
        if origin is tuple:
            if data is None: return tuple()
            return tuple(from_dict(args[0] if args else Any, x) for x in data)
        elif origin is list:
            if data is None: return []
            return [from_dict(args[0] if args else Any, x) for x in data]
        elif origin is dict:
            if data is None: return {}
            return {k: from_dict(args[1] if args else Any, v) for k, v in data.items()}
        elif origin is Union or type(origin) is types.UnionType:
            non_none_args = [a for a in args if a is not type(None)]
            if len(non_none_args) == 1:
                return from_dict(non_none_args[0], data)
            # Fallback for complex unions
            return data
            
    if dataclasses.is_dataclass(cls):
        hints = get_type_hints(cls)
        kwargs = {}
        for field in dataclasses.fields(cls):
            field_name = field.name
            if field_name in data:
                kwargs[field_name] = from_dict(hints.get(field_name, Any), data[field_name])
        return cls(**kwargs)
        
    if isinstance(cls, type) and issubclass(cls, Enum):
        return cls(data)
        
    return data

def _preprocess(data: Any) -> Any:
    if isinstance(data, bytes):
        return {"__bytes__": data.hex()}
    if isinstance(data, dict):
        return {k: _preprocess(v) for k, v in data.items()}
    if isinstance(data, (list, tuple)):
        return type(data)(_preprocess(x) for x in data)
    if dataclasses.is_dataclass(data):
        return _preprocess(dataclasses.asdict(data))
    return data

def _postprocess(data: Any) -> Any:
    if isinstance(data, dict):
        if "__bytes__" in data:
            return bytes.fromhex(data["__bytes__"])
        return {k: _postprocess(v) for k, v in data.items()}
    if isinstance(data, list):
        return [_postprocess(x) for x in data]
    return data

def save_result(result: ExperimentResult, filepath: str) -> None:
    """Atomic write to prevent corrupted trials."""
    tmp_path = filepath + ".tmp"
    with open(tmp_path, "wb") as f:
        processed_data = _preprocess(result)
        f.write(canonical_serialize(processed_data))
    os.replace(tmp_path, filepath)

def load_result(filepath: str) -> ExperimentResult:
    with open(filepath, "rb") as f:
        data = json.load(f)
    data = _postprocess(data)
    return from_dict(ExperimentResult, data)
