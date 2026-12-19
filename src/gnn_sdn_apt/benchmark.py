"""Fair multi-seed comparison of Random Forest, RF + graph aggregates, GCN and GAT.

IMPORTANT - what this benchmark is and is not
---------------------------------------------
The data are SYNTHETIC. Two scenarios are generated on purpose, so the thesis can
state *when* a graph model helps instead of claiming it always does:

* ``tabular``    - the attack is visible in the host's own counters (wide port
  scan). A per-host Random Forest is expected to do very well; this is the control.
* ``relational`` - the attack is a low-and-slow lateral-movement chain
  (A -> B -> C -> ... -> external). Every single flow looks like ordinary
  workstation-to-workstation traffic; only the *chain* is anomalous. This encodes
  the hypothesis the thesis wants to test. It demonstrates that the hypothesis is
  testable and where GNNs can help; it does NOT prove anything about real APTs.

Fairness rules enforced here: identical chronological split for every model,
identical hyper-parameter budget (small grid, selected on validation PR-AUC),
identical information (the RF may be given the same neighbourhood and temporal
context as the GNN), threshold chosen on validation only, several seeds.
"""
from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

from .graph.builder import build_graph_snapshots
from .graph.context import contextualize, neighbourhood_features

WINDOW_SECONDS = 10
START_TIME = 1_800_000_000.0


# --------------------------------------------------------------------------- #
# Synthetic scenario generator                                                 #
# --------------------------------------------------------------------------- #
def generate_scenario_flows(
    scenario: str,
    seed: int,
    windows: int = 600,
    workstations: int = 20,
    attack_start_probability: float | None = None,
) -> pd.DataFrame:
    """Return flow observations in the post-feature-engineering schema (with labels)."""
    if scenario not in ("tabular", "relational"):
        raise ValueError("scenario must be 'tabular' or 'relational'")
    if attack_start_probability is None:  # a scan is 1 positive node-window, a chain is ~4
        attack_start_probability = 0.25 if scenario == "tabular" else 0.08
    rng = np.random.default_rng(seed)
    ws = [f"10.0.1.{i}" for i in range(1, workstations + 1)]
    servers = [f"10.0.2.{i}" for i in range(1, 5)]
    admins = ["10.0.3.1", "10.0.3.2"]
    backup, external = "10.0.4.1", "203.0.113.9"
    rows: list[dict[str, Any]] = []

    def add(window: int, src: str, dst: str, port: int, nbytes: float, label: int, duration: float | None = None):
        nbytes = float(max(nbytes, 40.0))
        packets = max(1.0, nbytes / float(rng.uniform(300, 900)))
        length = duration if duration is not None else float(rng.uniform(1.0, 8.0))
        rows.append({
            "timestamp": START_TIME + window * WINDOW_SECONDS + float(rng.uniform(0, WINDOW_SECONDS - 0.5)),
            "ip_src": src, "ip_dst": dst,
            "packets_delta": packets, "bytes_delta": nbytes,
            "packet_rate": packets / length, "byte_rate": nbytes / length,
            "duration_sec": length, "ip_proto_num": 6,
            "src_port_num": int(rng.integers(32768, 60999)), "dst_port_num": port,
            "in_port_num": 1, "label": label,
        })

    lognorm = lambda mu, sigma: float(rng.lognormal(mu, sigma))  # noqa: E731
    admin_ports = [22, 445, 3389, 5985]
    wide_ports = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 1433, 3306, 3389, 5900, 8080, 8443, 9090]

    for window in range(windows):
        # --- benign background -------------------------------------------------
        for host in ws:
            if rng.random() < 0.7:
                for _ in range(int(rng.integers(1, 3))):
                    server = servers[int(rng.integers(len(servers)))]
                    port = int(rng.choice([80, 443, 445, 53]))
                    add(window, host, server, port, lognorm(8.0, 1.0), 0)
                    add(window, server, host, port, lognorm(9.5, 1.0), 0)
            # Hard negative for the relational scenario: isolated workstation-to-workstation
            # admin-port flows with the SAME byte distribution as lateral-movement hops.
            if rng.random() < 0.04:
                peer = ws[int(rng.integers(len(ws)))]
                if peer != host:
                    add(window, host, peer, int(rng.choice(admin_ports)), lognorm(7.0, 0.5), 0)
        for admin in admins:  # benign admin sweeps look like scans / lateral movement
            if rng.random() < 0.06:
                for target in rng.choice(ws, size=int(rng.integers(6, 12)), replace=False):
                    add(window, admin, str(target), int(rng.choice(admin_ports)), lognorm(6.0, 0.4), 0)
        if rng.random() < 0.10:  # benign bulk transfer (looks like exfiltration)
            add(window, backup, servers[int(rng.integers(len(servers)))], 445, lognorm(15.0, 0.5), 0, duration=6.0)

        # --- attacks ------------------------------------------------------------
        if rng.random() < attack_start_probability:
            if scenario == "tabular":
                victim = ws[int(rng.integers(len(ws)))]
                targets = rng.choice([h for h in ws if h != victim], size=int(rng.integers(8, 15)), replace=False)
                for target in targets:
                    add(window, victim, str(target), int(rng.choice(wide_ports)), lognorm(5.5, 0.4), 1, duration=1.0)
            else:
                length = int(rng.integers(3, 6))
                chain = [str(h) for h in rng.choice(ws, size=length, replace=False)]
                when = window
                for hop in range(length - 1):
                    add(when, chain[hop], chain[hop + 1], int(rng.choice(admin_ports)), lognorm(7.0, 0.5), 1)
                    when += int(rng.integers(0, 2))  # dwell of 0 or 1 windows between hops
                    if when >= windows:
                        break
                else:
                    add(min(when, windows - 1), chain[-1], external, 443, lognorm(10.5, 0.6), 1)

    frame = pd.DataFrame(rows).sort_values("timestamp").reset_index(drop=True)
    return frame


def build_snapshots(scenario: str, seed: int, windows: int = 600) -> list[dict[str, Any]]:
    flows = generate_scenario_flows(scenario, seed, windows=windows)
    return sorted(build_graph_snapshots(flows, window_seconds=WINDOW_SECONDS), key=lambda g: g["timestamp"])


# --------------------------------------------------------------------------- #
# Model runners                                                                #
# --------------------------------------------------------------------------- #
def _labeled_indices(graphs: list[dict[str, Any]]) -> list[int]:
    return [i for i, g in enumerate(graphs) if any(int(n.get("label", -1)) in (0, 1) for n in g["nodes"])]


def _partition(indices: list[int]):
    train_cut = max(2, int(len(indices) * 0.6))
    validation_cut = min(max(train_cut + 1, int(len(indices) * 0.8)), len(indices) - 1)
    return indices[:train_cut], indices[train_cut:validation_cut], indices[validation_cut:]


def _table(graphs: list[dict[str, Any]], indices: list[int], graph_aware: bool):
    xs, ys = [], []
    for i in indices:
        graph = graphs[i]
        if graph_aware:
            _names, matrix = neighbourhood_features(graph)
        else:
            matrix = np.asarray([n["features"] for n in graph["nodes"]], dtype=float)
        labels = np.asarray([int(n.get("label", -1)) for n in graph["nodes"]])
        keep = labels >= 0
        xs.append(matrix[keep])
        ys.append(labels[keep])
    return np.concatenate(xs), np.concatenate(ys)


def _metrics(y_val, s_val, y_test, s_test) -> dict[str, float]:
    from .models.train_gnn import choose_threshold, ranking_metrics, threshold_metrics

    threshold, _ = choose_threshold(y_val, s_val, 0.5)
    return {
        **ranking_metrics(y_test, s_test),
        "f1": threshold_metrics(y_test, s_test, threshold)["f1"],
        "threshold": threshold,
    }


RF_GRID = [dict(min_samples_leaf=1, max_depth=None), dict(min_samples_leaf=3, max_depth=12)]
GNN_GRID = [dict(learning_rate=0.005), dict(learning_rate=0.01)]


def run_random_forest(graphs, split, seed, graph_aware: bool) -> dict[str, float]:
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.metrics import average_precision_score

    train, validation, test = split
    x_tr, y_tr = _table(graphs, train, graph_aware)
    x_va, y_va = _table(graphs, validation, graph_aware)
    x_te, y_te = _table(graphs, test, graph_aware)
    best, best_value = None, -1.0
    for params in RF_GRID:
        model = RandomForestClassifier(n_estimators=300, class_weight="balanced", random_state=seed,
                                       n_jobs=-1, **params).fit(x_tr, y_tr)
        value = average_precision_score(y_va, model.predict_proba(x_va)[:, 1])
        if value > best_value:
            best, best_value = model, value
    return _metrics(y_va, best.predict_proba(x_va)[:, 1], y_te, best.predict_proba(x_te)[:, 1])


def run_gnn(graphs, split, seed, model_name: str, *, context_k: int, edge_mode: str = "real",
            epochs: int = 80, patience: int = 15, hidden_dim: int = 64) -> dict[str, float]:
    import torch

    from .graph.context import contextualize as _ctx
    from .models.pyg_data import Scalers, raw_graph, to_data
    from .models.train_gnn import DEFAULT_PREPROCESS, collect_scores, fit_gnn, ranking_metrics

    contextual = _ctx(graphs, context_k)
    raws = [raw_graph(g, DEFAULT_PREPROCESS) for g in contextual]
    train, validation, test = split
    scalers = Scalers.fit([raws[i] for i in train])

    def datas(indices):
        items = [to_data(raws[i], scalers) for i in indices]
        if edge_mode == "none":      # ablation: GNN without any edge
            for d in items:
                d.edge_index = torch.empty((2, 0), dtype=torch.long)
                d.edge_attr = torch.empty((0, d.edge_attr.size(1)))
        elif edge_mode == "shuffled":  # ablation: same number of edges, random endpoints
            gen = torch.Generator().manual_seed(seed)
            for d in items:
                n = d.x.size(0)
                if d.edge_index.size(1) and n > 1:
                    d.edge_index = torch.randint(0, n, d.edge_index.shape, generator=gen)
        return items

    tr, va, te = datas(train), datas(validation), datas(test)
    edge_dim = len(scalers.edge_mean) if scalers.edge_mean is not None else 0
    best, best_value = None, -1.0
    for params in GNN_GRID:
        kwargs = {} if model_name.endswith("_basic") else {"num_layers": 2}
        model, _epoch = fit_gnn(tr, va, model_name, input_dim=tr[0].x.size(1), edge_dim=edge_dim,
                                epochs=epochs, patience=patience, seed=seed, hidden_dim=hidden_dim,
                                model_kwargs=kwargs, **params)
        truth, scores = collect_scores(model, va)
        value = ranking_metrics(truth, scores)["pr_auc"]
        if value > best_value:
            best, best_value = model, value
    y_va, s_va = collect_scores(best, va)
    y_te, s_te = collect_scores(best, te)
    return _metrics(y_va, s_va, y_te, s_te)


MODEL_SPECS: dict[str, dict[str, Any]] = {
    "RF (host features)":        {"kind": "rf", "graph_aware": False},
    "RF + graph aggregates":     {"kind": "rf", "graph_aware": True},
    "GCN basic (original)":      {"kind": "gnn", "name": "gcn_basic", "context_k": 0},
    "GAT basic (original)":      {"kind": "gnn", "name": "gat_basic", "context_k": 0},
    "GCN+ (this work)":          {"kind": "gnn", "name": "gcn", "context_k": 1},
    "GAT+ (this work)":          {"kind": "gnn", "name": "gat", "context_k": 1},
    "GCN+ ablation: no edges":   {"kind": "gnn", "name": "gcn", "context_k": 1, "edge_mode": "none"},
    "GCN+ ablation: shuffled":   {"kind": "gnn", "name": "gcn", "context_k": 1, "edge_mode": "shuffled"},
    "GAT+ ablation: no edges":   {"kind": "gnn", "name": "gat", "context_k": 1, "edge_mode": "none"},
    "GAT+ ablation: shuffled":   {"kind": "gnn", "name": "gat", "context_k": 1, "edge_mode": "shuffled"},
}


def run_one_seed(scenario: str, seed: int, windows: int, models: list[str]) -> dict[str, dict[str, float]]:
    graphs = build_snapshots(scenario, seed, windows)
    # The temporal-context version of each snapshot is derived from the same list, so every
    # model is trained and tested on exactly the same snapshot indices and the same labels.
    indices = _labeled_indices(graphs)
    split = _partition(indices)
    context_graphs = contextualize(graphs, 1)
    results: dict[str, dict[str, float]] = {}
    for name in models:
        spec = MODEL_SPECS[name]
        if spec["kind"] == "rf":
            source = context_graphs if spec["graph_aware"] else graphs
            results[name] = run_random_forest(source, split, seed, spec["graph_aware"])
        else:
            results[name] = run_gnn(graphs, split, seed, spec["name"], context_k=spec["context_k"],
                                    edge_mode=spec.get("edge_mode", "real"))
        results[name]["test_positives"] = int(sum(
            1 for i in split[2] for n in graphs[i]["nodes"] if int(n.get("label", -1)) == 1))
    return results


def summarize(per_seed: list[dict[str, dict[str, float]]], reference: str) -> dict[str, Any]:
    """Mean/std per model and a paired sign-test style comparison against ``reference``."""
    from scipy.stats import wilcoxon

    table: dict[str, Any] = {}
    names = list(per_seed[0])
    for name in names:
        entry: dict[str, Any] = {}
        for metric in ("pr_auc", "roc_auc", "recall_at_fpr", "f1"):
            values = np.asarray([run[name][metric] for run in per_seed], dtype=float)
            entry[metric] = {"mean": float(np.nanmean(values)), "std": float(np.nanstd(values, ddof=1)) if len(values) > 1 else 0.0}
        if reference in per_seed[0] and name != reference:
            diff = np.asarray([run[name]["pr_auc"] - run[reference]["pr_auc"] for run in per_seed])
            entry["vs_reference_pr_auc"] = {
                "reference": reference,
                "mean_difference": float(diff.mean()),
                "wins": int((diff > 0).sum()), "losses": int((diff < 0).sum()), "n": int(len(diff)),
                "wilcoxon_p": float(wilcoxon(diff).pvalue) if np.any(diff != 0) and len(diff) >= 5 else None,
            }
        table[name] = entry
    return table


def to_markdown(scenario: str, table: dict[str, Any], seeds: int, positives: float) -> str:
    lines = [
        f"### Scénario `{scenario}` — {seeds} seeds (≈{positives:.0f} nœuds suspects en test par seed)",
        "",
        "| Modèle | PR-AUC | ROC-AUC | Rappel @ FPR≤5% | F1 (seuil validation) |",
        "|---|---|---|---|---|",
    ]
    for name, entry in table.items():
        cells = [f"{entry[m]['mean']:.3f} ± {entry[m]['std']:.3f}" for m in ("pr_auc", "roc_auc", "recall_at_fpr", "f1")]
        lines.append(f"| {name} | " + " | ".join(cells) + " |")
    return "\n".join(lines) + "\n"


def run_benchmark(
    scenarios: list[str], seeds: list[int], windows: int, models: list[str],
    output_dir: str | Path, reference: str = "RF + graph aggregates",
) -> dict[str, Any]:
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    report: dict[str, Any] = {"synthetic": True, "windows": windows, "seeds": seeds, "scenarios": {}}
    markdown = ["# Benchmark RF vs GCN/GAT (données SYNTHÉTIQUES)\n"]
    for scenario in scenarios:
        per_seed = []
        for seed in seeds:
            per_seed.append(run_one_seed(scenario, seed, windows, models))
            print(f"[{scenario}] seed {seed} done", flush=True)
        table = summarize(per_seed, reference)
        positives = float(np.mean([run[models[0]]["test_positives"] for run in per_seed]))
        report["scenarios"][scenario] = {"summary": table, "per_seed": per_seed}
        markdown.append(to_markdown(scenario, table, len(seeds), positives))
        (out / "benchmark.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    (out / "benchmark.md").write_text("\n".join(markdown), encoding="utf-8")
    return report
