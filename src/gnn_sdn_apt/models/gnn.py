"""Optional PyTorch Geometric model definitions.

``gcn`` / ``gat`` are direction-aware, edge-aware, residual node classifiers.
``gcn_basic`` / ``gat_basic`` are the original two-layer models, kept unchanged
in behaviour so the improvement can be reported as an ablation.

Why the original models under-perform a Random Forest on host-level data:

* they symmetrise the graph, so A->B and B->A look identical (the direction of a
  lateral-movement chain is lost);
* they ignore edge attributes (bytes, rate, duration, age);
* mean-style aggregation smooths a node's *own* features with its neighbours',
  so a lone suspicious host is diluted by benign neighbours; a Random Forest
  never has this problem because it only looks at the node itself.

The new models fix these three points: separate in/out message passing, edge
features, and a dedicated self path with residual connections.
"""
from __future__ import annotations

try:
    import torch
    from torch import nn
    import torch.nn.functional as F
    from torch_geometric.nn import GATConv, GATv2Conv, GCNConv
    from torch_geometric.utils import to_undirected
except ImportError as exc:  # keep the core pipeline usable without optional GNN dependencies
    raise ImportError(
        "GNN support requires the optional dependencies. Install with: pip install -e '.[ml]'"
    ) from exc


# --------------------------------------------------------------------------- #
# Original models (ablation baselines)                                         #
# --------------------------------------------------------------------------- #
class GCNBasic(nn.Module):
    """Two-layer GCN on the symmetrised graph (original architecture)."""

    def __init__(self, input_dim: int, hidden_dim: int = 32, dropout: float = 0.25, **_ignored):
        super().__init__()
        self.conv1 = GCNConv(input_dim, hidden_dim)
        self.conv2 = GCNConv(hidden_dim, 2)
        self.dropout = dropout

    def forward(self, x, edge_index, edge_attr=None):
        edge_index = to_undirected(edge_index, num_nodes=x.size(0))
        x = F.relu(self.conv1(x, edge_index))
        x = F.dropout(x, p=self.dropout, training=self.training)
        return self.conv2(x, edge_index)


class GATBasic(nn.Module):
    """Two-layer, four-head GAT on the symmetrised graph (original architecture)."""

    def __init__(self, input_dim: int, hidden_dim: int = 32, dropout: float = 0.25, **_ignored):
        super().__init__()
        heads = 4
        head_dim = max(4, hidden_dim // heads)
        self.conv1 = GATConv(input_dim, head_dim, heads=heads, dropout=dropout)
        self.conv2 = GATConv(head_dim * heads, 2, heads=1, concat=False, dropout=dropout)
        self.dropout = dropout

    def forward(self, x, edge_index, edge_attr=None):
        edge_index = to_undirected(edge_index, num_nodes=x.size(0))
        x = F.elu(self.conv1(x, edge_index))
        x = F.dropout(x, p=self.dropout, training=self.training)
        return self.conv2(x, edge_index)


# --------------------------------------------------------------------------- #
# Improved models                                                              #
# --------------------------------------------------------------------------- #
class _DirectedBlock(nn.Module):
    """h' = h + drop(act(LN(W_self h + agg_in(h) + agg_out(h)))).

    ``agg_in`` receives messages along the edge direction (who talked to me),
    ``agg_out`` along the reversed direction (whom did I talk to).
    """

    def __init__(self, kind: str, hidden: int, edge_dim: int, heads: int, dropout: float):
        super().__init__()
        self.kind = kind
        self.self_lin = nn.Linear(hidden, hidden)
        if kind == "gcn":
            # Self-loops are required: with add_self_loops=False, gcn_norm sets the
            # message of every source with in-degree 0 to zero on directed edges.
            self.conv_in = GCNConv(hidden, hidden, add_self_loops=True)
            self.conv_out = GCNConv(hidden, hidden, add_self_loops=True)
        else:
            head_dim = max(4, hidden // heads)
            if head_dim * heads != hidden:
                raise ValueError("hidden_dim must be divisible by the number of heads")
            kwargs = dict(heads=heads, add_self_loops=False, dropout=dropout,
                          edge_dim=edge_dim if edge_dim > 0 else None)
            self.conv_in = GATv2Conv(hidden, head_dim, **kwargs)
            self.conv_out = GATv2Conv(hidden, head_dim, **kwargs)
        self.norm = nn.LayerNorm(hidden)
        self.dropout = dropout

    def forward(self, h, edge_index, reverse_index, edge_attr, edge_weight):
        if self.kind == "gcn":
            message = self.conv_in(h, edge_index, edge_weight) + self.conv_out(h, reverse_index, edge_weight)
        else:
            message = self.conv_in(h, edge_index, edge_attr) + self.conv_out(h, reverse_index, edge_attr)
        update = self.norm(self.self_lin(h) + message)
        return h + F.dropout(F.gelu(update), p=self.dropout, training=self.training)


class DirectedGraphClassifier(nn.Module):
    """Direction- and edge-aware GCN or GAT node classifier with residual blocks."""

    def __init__(
        self,
        input_dim: int,
        hidden_dim: int = 64,
        edge_dim: int = 0,
        kind: str = "gcn",
        num_layers: int = 2,
        heads: int = 4,
        dropout: float = 0.2,
        **_ignored,
    ):
        super().__init__()
        if kind not in ("gcn", "gat"):
            raise ValueError("kind must be gcn or gat")
        self.kind = kind
        self.edge_dim = edge_dim
        self.encoder = nn.Sequential(nn.Linear(input_dim, hidden_dim), nn.GELU(), nn.LayerNorm(hidden_dim))
        # GCNConv only accepts a scalar weight per edge: learn it from the edge features.
        self.edge_gate = (
            nn.Sequential(nn.Linear(edge_dim, 16), nn.GELU(), nn.Linear(16, 1), nn.Sigmoid())
            if kind == "gcn" and edge_dim > 0 else None
        )
        self.blocks = nn.ModuleList([
            _DirectedBlock(kind, hidden_dim, edge_dim, heads, dropout) for _ in range(num_layers)
        ])
        self.head = nn.Sequential(
            nn.Linear(hidden_dim, hidden_dim), nn.GELU(), nn.Dropout(dropout), nn.Linear(hidden_dim, 2)
        )

    def forward(self, x, edge_index, edge_attr=None):
        h = self.encoder(x)
        reverse_index = edge_index.flip(0)
        edge_weight = None
        if self.edge_gate is not None and edge_attr is not None and edge_attr.numel():
            edge_weight = self.edge_gate(edge_attr).squeeze(-1)
        if self.kind == "gat" and (edge_attr is None or self.edge_dim == 0):
            edge_attr = None
        for block in self.blocks:
            h = block(h, edge_index, reverse_index, edge_attr, edge_weight)
        return self.head(h)


MODEL_NAMES = ("gcn", "gat", "gcn_basic", "gat_basic")


def create_model(model_name: str, input_dim: int, hidden_dim: int = 64, edge_dim: int = 0, **kwargs):
    """Instantiate a supported GNN architecture."""
    normalized = model_name.strip().lower()
    if normalized == "gcn_basic":
        return GCNBasic(input_dim, hidden_dim=hidden_dim)
    if normalized == "gat_basic":
        return GATBasic(input_dim, hidden_dim=hidden_dim)
    if normalized in ("gcn", "gat"):
        return DirectedGraphClassifier(
            input_dim, hidden_dim=hidden_dim, edge_dim=edge_dim, kind=normalized, **kwargs
        )
    raise ValueError(f"Unsupported GNN model: {model_name}. Choose one of {', '.join(MODEL_NAMES)}.")
