"""Architectures, checkpoint round-trip and benchmark plumbing (needs the ml extra)."""
import pytest

torch = pytest.importorskip("torch")
pytest.importorskip("torch_geometric")

from gnn_sdn_apt.models.gnn import create_model  # noqa: E402


@pytest.mark.parametrize("name", ["gcn", "gat", "gcn_basic", "gat_basic"])
def test_every_architecture_runs_with_and_without_edges(name):
    model = create_model(name, input_dim=6, hidden_dim=16, edge_dim=3)
    x = torch.randn(5, 6)
    edge_index = torch.tensor([[0, 1, 2], [1, 2, 3]])
    edge_attr = torch.randn(3, 3)
    assert model(x, edge_index, edge_attr).shape == (5, 2)
    empty = torch.empty((2, 0), dtype=torch.long)
    assert model(x, empty, torch.empty((0, 3))).shape == (5, 2)


def test_new_models_are_direction_aware_basic_models_are_not():
    torch.manual_seed(0)
    x = torch.randn(4, 6)
    forward = torch.tensor([[0, 1], [1, 2]])
    backward = forward.flip(0)
    for name, aware in [("gcn", True), ("gat", True), ("gcn_basic", False), ("gat_basic", False)]:
        model = create_model(name, input_dim=6, hidden_dim=16, edge_dim=0).eval()
        same = torch.allclose(model(x, forward), model(x, backward), atol=1e-6)
        assert same != aware, name


def test_edge_features_change_the_prediction_of_new_models():
    """GAT edge attributes act through attention, so the target needs >= 2 in-neighbours."""
    torch.manual_seed(0)
    x = torch.randn(3, 6)
    edge_index = torch.tensor([[0, 1], [2, 2]])
    flat = torch.zeros(2, 2)
    skewed = torch.tensor([[5.0, 5.0], [-5.0, -5.0]])
    for name in ("gat", "gcn"):
        model = create_model(name, input_dim=6, hidden_dim=16, edge_dim=2).eval()
        assert not torch.allclose(model(x, edge_index, flat), model(x, edge_index, skewed)), name


def test_checkpoint_roundtrip_with_temporal_context(tmp_path):
    from gnn_sdn_apt.benchmark import build_snapshots
    from gnn_sdn_apt.graph.io import read_graphs, write_graphs
    from gnn_sdn_apt.inference import score_gnn_nodes
    from gnn_sdn_apt.models.train_gnn import train_gnn

    graphs = build_snapshots("relational", seed=1, windows=60)
    path = tmp_path / "graphs.jsonl"
    write_graphs(graphs, path)
    report = train_gnn(path, tmp_path / "m.pt", tmp_path / "r.json", model_name="gat",
                       epochs=3, calibrate_threshold=True, context_k=1)
    assert report["context_k"] == 1 and 0.0 <= report["pr_auc"] <= 1.0
    loaded = read_graphs(path)
    scores = score_gnn_nodes(loaded[-1], tmp_path / "m.pt", history=loaded[:-1])
    assert scores and all(0.0 <= s["score"] <= 1.0 for s in scores)


def test_benchmark_generator_is_deterministic_and_has_both_classes():
    from gnn_sdn_apt.benchmark import generate_scenario_flows

    a = generate_scenario_flows("relational", 3, windows=80)
    b = generate_scenario_flows("relational", 3, windows=80)
    assert a.equals(b)
    assert set(a["label"].unique()) == {0, 1}
    with pytest.raises(ValueError):
        generate_scenario_flows("nope", 0)
