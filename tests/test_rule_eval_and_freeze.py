import json

import pytest

from gnn_sdn_apt.demo_data import generate_apt_capture
from gnn_sdn_apt.freeze import freeze_dataset, verify_dataset
from gnn_sdn_apt.rule_eval import evaluate_rules


@pytest.fixture()
def capture(tmp_path):
    generate_apt_capture(tmp_path / "raw.csv", tmp_path / "labels.csv")
    return tmp_path / "raw.csv", tmp_path / "labels.csv"


def test_every_stage_is_detected_with_a_realistic_delay_and_no_false_positive(capture):
    result = evaluate_rules(*capture)
    assert result["attacks"] == 5 and result["detected"] == 5
    assert result["false_positives"] == 0
    stages = {a["scenario"]: a for a in result["per_attack"] if a["src_ip"] == "10.0.0.3"}
    # Slow discovery needs >= 120 s of observed spread, beaconing needs 6 connections:
    # neither can be detected instantly, and the replay must show that.
    assert stages["apt_stage1_slow_discovery"]["delay_seconds"] >= 120
    assert stages["apt_stage2_c2_beacon"]["delay_seconds"] >= 150
    assert "SDN-RECON-SLOW-001" in stages["apt_stage1_slow_discovery"]["rules"]
    assert result["per_rule"]["SDN-C2-BEACON-001"]["matched_attack"] >= 1


def test_unannotated_hosts_are_unlabeled_not_false_positives(capture, tmp_path):
    raw, labels = capture
    keep = [line for line in labels.read_text().splitlines()
            if "apt_stage" not in line or "slow_discovery" in line]
    partial = tmp_path / "partial.csv"
    partial.write_text("\n".join(keep) + "\n")
    result = evaluate_rules(raw, partial)
    assert result["false_positives"] == 0
    assert sum(v["unlabeled"] for v in result["per_rule"].values()) >= 1


def test_a_benign_annotation_turns_a_finding_into_a_false_positive(capture, tmp_path):
    raw, labels = capture
    wrong = tmp_path / "wrong.csv"
    lines = [line.replace(",1,apt_stage", ",0,apt_stage") for line in labels.read_text().splitlines()]
    wrong.write_text("\n".join(lines) + "\n")
    result = evaluate_rules(raw, wrong)
    assert result["attacks"] == 0
    assert result["false_positives"] >= 4 and result["false_positives_per_hour"] > 0


def test_rule_eval_validates_inputs(capture, tmp_path):
    with pytest.raises(ValueError):
        evaluate_rules(*capture, step_seconds=0)
    empty = tmp_path / "empty.csv"
    empty.write_text("timestamp,ip_src,ip_dst\n")
    with pytest.raises(ValueError):
        evaluate_rules(empty, capture[1])


def test_freeze_writes_manifest_and_detects_tampering(capture, tmp_path):
    config = tmp_path / "config.yaml"
    config.write_text("paths: {}\n")
    out = tmp_path / "frozen" / "run1"
    manifest = freeze_dataset(*capture, config, out, note="unit test", repo_root=tmp_path)
    assert manifest["capture"]["annotation_label_counts"] == {"0": 1, "1": 5}
    assert manifest["capture"]["raw_rows"] > 100 and manifest["note"] == "unit test"
    assert json.loads((out / "manifest.json").read_text())["files"]["raw"]["sha256"]
    assert verify_dataset(out)["ok"] is True
    with pytest.raises(FileExistsError):
        freeze_dataset(*capture, config, out)
    (out / "raw.csv").chmod(0o644)
    (out / "raw.csv").write_text("tampered")
    report = verify_dataset(out)
    assert report["ok"] is False and "checksum mismatch" in report["problems"][0]


def test_freeze_refuses_missing_inputs(tmp_path):
    with pytest.raises(FileNotFoundError):
        freeze_dataset(tmp_path / "a.csv", tmp_path / "b.csv", tmp_path / "c.yaml", tmp_path / "o")
