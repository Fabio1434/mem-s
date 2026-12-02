import importlib.util
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "run_apt_demo.py"


def test_apt_demo_script_reports_each_stage(tmp_path):
    spec = importlib.util.spec_from_file_location("run_apt_demo", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    result = module.run_apt_demo(tmp_path)
    rules = {item["rule_id"] for item in result["incidents"]}
    assert {"SDN-RECON-SLOW-001", "SDN-C2-BEACON-001", "SDN-LATERAL-CHAIN-001",
            "SDN-EXFIL-VOLUME-001", "SDN-APT-CHAIN-001"} <= rules
    assert "SDN-RECON-FANOUT-001" not in rules  # the slow scan evades the classic rule
    assert "Synthetic" in result["disclaimer"]
    # Re-running starts from a clean database and gives the same number of incidents.
    assert len(module.run_apt_demo(tmp_path)["incidents"]) == len(result["incidents"])
