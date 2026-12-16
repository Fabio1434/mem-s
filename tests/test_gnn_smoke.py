"""Optional GNN smoke tests; they run in CI with the ml extra installed."""
import pytest

torch = pytest.importorskip("torch")
pytest.importorskip("torch_geometric")

from gnn_sdn_apt.demo_data import generate_demo_capture
from gnn_sdn_apt.pipeline import build_dataset
from gnn_sdn_apt.models.train_gnn import _to_data, train_gnn
from gnn_sdn_apt.schema import EDGE_FEATURE_NAMES, NODE_FEATURE_NAMES


@pytest.mark.parametrize("model_name", ["gcn", "gat"])
def test_gnn_train_and_save_checkpoint_on_synthetic_graphs(tmp_path, model_name):
    import yaml

    raw = tmp_path / "raw.csv"
    labels = tmp_path / "labels.csv"
    graphs = tmp_path / "graphs.jsonl"
    features = tmp_path / "features.csv"
    config = tmp_path / "config.yaml"
    generate_demo_capture(raw, labels, polls=40)
    config.write_text(yaml.safe_dump({
        "paths": {
            "raw_flows": str(raw),
            "scenario_labels": str(labels),
            "features": str(features),
            "graphs": str(graphs),
        },
        "graph": {"temporal_window_seconds": 10},
    }), encoding="utf-8")

    prepared = build_dataset(config)
    assert prepared["graph_snapshots"] >= 12

    checkpoint = tmp_path / f"{model_name}.pt"
    report_file = tmp_path / f"{model_name}_metrics.json"
    report = train_gnn(
        graphs, checkpoint, report_file,
        model_name=model_name, epochs=2, calibrate_threshold=True,
    )
    assert checkpoint.exists() and report_file.exists()
    assert report["split_method"] == "temporal-train-validation-test"
    assert report["test_observations"] > 0
    assert report["split_method"] == "temporal-train-validation-test"
    assert report["edge_features_used"] is (model_name == "gat")
    assert 0.0 <= report["f1"] <= 1.0

    from gnn_sdn_apt.graph.io import read_graphs
    from gnn_sdn_apt.inference import load_saved_threshold, score_gnn_nodes

    latest_snapshot = read_graphs(graphs)[-1]
    scores = score_gnn_nodes(latest_snapshot, checkpoint)
    assert scores
    assert all(0.0 <= item["score"] <= 1.0 for item in scores)
    assert 0.0 <= load_saved_threshold(model_name, checkpoint) <= 1.0



def test_edge_aware_data_keeps_flow_features_for_both_message_directions():
    graph = {
        "nodes": [
            {"id": "h1", "features": [1.0] * len(NODE_FEATURE_NAMES), "label": 1},
            {"id": "h2", "features": [2.0] * len(NODE_FEATURE_NAMES), "label": 0},
        ],
        "edges": [{
            "source": "h1",
            "target": "h2",
            "features": [10.0, 20.0, 3.0, 4.0, 5.0],
            "label": 1,
        }],
    }
    data = _to_data(graph)
    assert data.edge_index.shape == (2, 2)
    assert data.edge_attr.shape == (2, len(EDGE_FEATURE_NAMES))
    assert data.edge_attr.tolist() == [
        [10.0, 20.0, 3.0, 4.0, 5.0],
        [10.0, 20.0, 3.0, 4.0, 5.0],
    ]
