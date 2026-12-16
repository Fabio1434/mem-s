from gnn_sdn_apt.graph.io import write_graphs
from gnn_sdn_apt.models.baseline import load_baseline, train_baseline
from gnn_sdn_apt.schema import NODE_FEATURE_NAMES


def test_random_forest_baseline_trains_and_saves_metrics(tmp_path):
    graphs = []
    for index in range(6):
        graphs.append({
            "timestamp": float(100 + index * 10),
            "nodes": [
                {
                    "id": "10.0.0.1",
                    "features": [float(index + 1)] * len(NODE_FEATURE_NAMES),
                    "label": 0,
                },
                {
                    "id": "10.0.0.2",
                    "features": [float(index + 20)] * len(NODE_FEATURE_NAMES),
                    "label": 1,
                },
            ],
            "edges": [],
        })
    graph_file = tmp_path / "graphs.jsonl"
    model_file = tmp_path / "baseline.joblib"
    report_file = tmp_path / "metrics.json"
    write_graphs(graphs, graph_file)

    report = train_baseline(graph_file, model_file, report_file)
    estimator, feature_names = load_baseline(model_file)

    assert model_file.exists()
    assert report_file.exists()
    assert len(feature_names) == len(NODE_FEATURE_NAMES)
    assert report["model"] == "RandomForest"
    assert "f1" in report
    assert estimator.predict([[1.0] * len(NODE_FEATURE_NAMES)]).shape == (1,)


def test_baseline_can_calibrate_threshold_on_middle_temporal_windows(tmp_path):
    import json

    graphs = []
    for index in range(10):
        graphs.append({
            "timestamp": float(100 + index * 10),
            "nodes": [
                {
                    "id": "10.0.0.1",
                    "features": [float(index + 1)] * len(NODE_FEATURE_NAMES),
                    "label": 0,
                },
                {
                    "id": "10.0.0.2",
                    "features": [float(index + 20)] * len(NODE_FEATURE_NAMES),
                    "label": 1,
                },
            ],
            "edges": [],
        })
    graph_file = tmp_path / "graphs.jsonl"
    model_file = tmp_path / "baseline.joblib"
    report_file = tmp_path / "metrics.json"
    write_graphs(graphs, graph_file)

    report = train_baseline(
        graph_file,
        model_file,
        report_file,
        threshold=0.9,
        calibrate_threshold=True,
    )
    persisted = json.loads(report_file.read_text(encoding="utf-8"))
    assert report["threshold_selection"] == "validation-f1"
    assert report["validation_observations"] > 0
    assert 0.0 <= report["threshold"] <= 1.0
    assert persisted["threshold"] == report["threshold"]


def test_baseline_inference_returns_only_source_nodes(tmp_path):
    from gnn_sdn_apt.inference import score_baseline_nodes

    graphs = []
    for index in range(6):
        graphs.append({
            "timestamp": float(100 + index * 10),
            "nodes": [
                {
                    "id": "10.0.0.1",
                    "features": [float(index + 1)] * len(NODE_FEATURE_NAMES),
                    "label": 0,
                },
                {
                    "id": "10.0.0.2",
                    "features": [float(index + 20)] * len(NODE_FEATURE_NAMES),
                    "label": 1,
                },
            ],
            "edges": [],
        })
    graph_file = tmp_path / "graphs.jsonl"
    model_file = tmp_path / "baseline.joblib"
    report_file = tmp_path / "metrics.json"
    write_graphs(graphs, graph_file)
    train_baseline(graph_file, model_file, report_file)

    snapshot = {
        "timestamp": 200,
        "nodes": [
            {"id": "10.0.0.1", "features": [1.0] * len(NODE_FEATURE_NAMES), "label": -1},
            {"id": "10.0.0.2", "features": [0.0] * len(NODE_FEATURE_NAMES), "label": -1},
        ],
        "edges": [{"source": "10.0.0.1", "target": "10.0.0.2", "features": [], "label": -1}],
    }
    scores = score_baseline_nodes(snapshot, model_file)
    assert len(scores) == 1
    assert scores[0]["source_ip"] == "10.0.0.1"



def test_baseline_refuses_random_node_fallback_when_temporal_split_is_too_small(tmp_path):
    import pytest

    graphs = []
    for index in range(3):
        graphs.append({
            "timestamp": float(100 + index * 10),
            "nodes": [
                {"id": "h1", "features": [float(index + 1)] * len(NODE_FEATURE_NAMES), "label": 0},
                {"id": "h2", "features": [float(index + 20)] * len(NODE_FEATURE_NAMES), "label": 1},
                {"id": "h3", "features": [float(index + 2)] * len(NODE_FEATURE_NAMES), "label": 0},
                {"id": "h4", "features": [float(index + 30)] * len(NODE_FEATURE_NAMES), "label": 1},
            ],
            "edges": [],
        })
    graph_file = tmp_path / "graphs.jsonl"
    write_graphs(graphs, graph_file)
    with pytest.raises(ValueError, match="At least 4 distinct graph timestamps"):
        train_baseline(graph_file, tmp_path / "rf.joblib", tmp_path / "metrics.json")
