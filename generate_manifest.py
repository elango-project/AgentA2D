import os
import hashlib
import subprocess
import sys
import json

def generate_manifest():
    print("Generating freeze manifest...")
    manifest = {
        "PRIMARY_SCIENTIFIC_DATASET": "FROZEN",
        "SCIENTIFIC_RESULTS": "FROZEN",
        "timestamp": "2026-10-07T17:47:19+05:30",
        "python_version": sys.version,
        "dataset_files": 1000
    }
    
    # Get git commit
    try:
        commit = subprocess.check_output(["git", "rev-parse", "HEAD"]).decode("utf-8").strip()
        manifest["git_commit"] = commit
    except Exception:
        manifest["git_commit"] = "unknown"
        
    # Get dependencies
    try:
        reqs = subprocess.check_output([sys.executable, "-m", "pip", "freeze"]).decode("utf-8").strip()
        manifest["dependencies"] = reqs.split("\n")
    except Exception:
        manifest["dependencies"] = []
        
    # Hash dataset
    dataset_dir = "results_phase_c"
    hasher = hashlib.sha256()
    
    if os.path.exists(dataset_dir):
        files = sorted([f for f in os.listdir(dataset_dir) if f.endswith(".json")])
        for f in files:
            with open(os.path.join(dataset_dir, f), "rb") as fp:
                hasher.update(fp.read())
        manifest["dataset_hash_sha256"] = hasher.hexdigest()
    else:
        manifest["dataset_hash_sha256"] = "directory_not_found"
        
    # Check analysis files exist
    analysis_files = [
        "phase_c_analysis_report.md",
        "phase_c_analysis_audit.md",
        "analysis_phase_c.py"
    ]
    manifest["analysis_artifacts"] = {f: os.path.exists(f) for f in analysis_files}
    manifest["phase_c_statistics_exists"] = os.path.exists("phase_c_statistics")
    manifest["phase_c_figures_exists"] = os.path.exists("phase_c_figures")
    
    with open("scientific_freeze_manifest.json", "w") as f:
        json.dump(manifest, f, indent=2)
        
    print("Manifest generated: scientific_freeze_manifest.json")

if __name__ == "__main__":
    generate_manifest()
