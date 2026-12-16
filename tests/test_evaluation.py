import json

import pytest

from gnn_sdn_apt.evaluation import compare_model_reports, summarize_mitigation_events


def test_compare_model_reports_writes_csv(tmp_path):
    reports = tmp_path / "reports"
    reports.mkdir()
    (reports / "baseline_metrics.json").write_text(json.dumps({
        "model": "RandomForest", "split_method": "temporal", "threshold": 0.9,
        "accuracy": 0.9, "precision": 0.8, "recall": 0.7, "f1": 0.75,
        "false_positive_rate": 0.1, "false_negative_rate": 0.2, "test_observations": 20,
    }), encoding="utf-8")
    output = reports / "comparison.csv"

    rows = compare_model_reports(reports, output)
    assert rows[0]["model"] == "RandomForest"
    assert output.exists()


def test_mitigation_latency_summary(tmp_path):
    event_file = tmp_path / "events.jsonl"
    event_file.write_text(
        '{"source_ip":"10.0.0.1","decision_action_latency_seconds":0.5}\n'
        '{"source_ip":"10.0.0.2","decision_action_latency_seconds":1.5}\n',
        encoding="utf-8",
    )
    result = summarize_mitigation_events(event_file)
    assert result["events"] == 2
    assert result["unique_sources"] == 2
    assert result["mean_decision_action_latency_seconds"] == 1.0


def test_compare_without_reports_fails_clearly(tmp_path):
    with pytest.raises(FileNotFoundError):
        compare_model_reports(tmp_path)


def test_detection_delay_reports_misses_and_false_alerts():
    from gnn_sdn_apt.evaluation import detection_delays

    annotations = [
        {"timestamp_start": 100.0, "timestamp_end": 200.0, "src_ip": "10.0.0.3", "label": 1, "scenario": "a"},
        {"timestamp_start": 300.0, "timestamp_end": 400.0, "src_ip": "10.0.0.4", "label": 1, "scenario": "b"},
        {"timestamp_start": 0.0, "timestamp_end": 500.0, "src_ip": "10.0.0.1", "label": 0, "scenario": "n"},
    ]
    scores = [
        {"source_ip": "10.0.0.3", "timestamp": 90.0, "score": 0.99},   # before the attack: false alert
        {"source_ip": "10.0.0.3", "timestamp": 130.0, "score": 0.95},  # first valid alert, delay 30
        {"source_ip": "10.0.0.3", "timestamp": 140.0, "score": 0.40},  # below threshold
        {"source_ip": "10.0.0.1", "timestamp": 150.0, "score": 0.97},  # benign host: false alert
    ]
    result = detection_delays(scores, annotations, threshold=0.9)
    assert result["attacks"] == 2 and result["detected"] == 1
    assert result["detection_rate"] == 0.5
    assert result["per_attack"][0]["delay_seconds"] == 30.0
    assert result["per_attack"][1]["delay_seconds"] is None  # a miss stays in the denominator
    assert result["false_alerts"] == 2


def test_bootstrap_ci_is_reproducible_and_wider_with_blocks():
    from gnn_sdn_apt.evaluation import bootstrap_metric_ci

    y_true = [0, 0, 1, 1] * 10
    y_pred = [0, 0, 1, 0] * 10
    first = bootstrap_metric_ci(y_true, y_pred, "recall", n_boot=300, seed=3)
    assert first == bootstrap_metric_ci(y_true, y_pred, "recall", n_boot=300, seed=3)
    assert first["ci_low"] <= first["estimate"] <= first["ci_high"]
    blocked = bootstrap_metric_ci(y_true, y_pred, "recall", n_boot=300, block_size=8, seed=3)
    assert blocked["block_size"] == 8
    with pytest.raises(ValueError):
        bootstrap_metric_ci(y_true, y_pred, "auc")
    with pytest.raises(ValueError):
        bootstrap_metric_ci([], [], "f1")


def test_comparison_markdown_table(tmp_path):
    from gnn_sdn_apt.evaluation import compare_model_reports

    (tmp_path / "baseline_metrics.json").write_text(
        json.dumps({"model": "rf", "f1": 0.5, "threshold": 0.9, "test_observations": 4}))
    out = tmp_path / "cmp.md"
    compare_model_reports(tmp_path, markdown_path=out)
    text = out.read_text()
    assert text.startswith("| model |") and "0.500" in text and "n/a" in text



def test_comparison_warns_when_model_reports_use_different_test_timestamps(tmp_path):
    reports = tmp_path / "reports"
    reports.mkdir()
    for name, timestamps in [
        ("baseline_metrics.json", [10.0, 20.0]),
        ("gat_metrics.json", [30.0, 40.0]),
    ]:
        (reports / name).write_text(json.dumps({
            "model": name,
            "split_method": "temporal-train-validation-test",
            "threshold": 0.5,
            "accuracy": 0.8,
            "precision": 0.8,
            "recall": 0.8,
            "f1": 0.8,
            "false_positive_rate": 0.1,
            "false_negative_rate": 0.2,
            "test_observations": 20,
            "test_timestamps": timestamps,
        }), encoding="utf-8")
    rows = compare_model_reports(reports)
    assert all(row["same_test_partition"] is False for row in rows)
    assert all("NOT DIRECTLY COMPARABLE" in row["comparison_note"] for row in rows)
