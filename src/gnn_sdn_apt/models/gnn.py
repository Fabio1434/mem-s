"""Optional PyTorch Geometric model definitions."""
from __future__ import annotations

try:
    import torch
    from torch import nn
    import torch.nn.functional as F
    from torch_geometric.nn import GATConv, GCNConv
except ImportError as exc:  # keep the core pipeline usable without optional GNN dependencies
    raise ImportError(
        "GNN support requires the optional dependencies. Install with: pip install -e '.[ml]'"
    ) from exc


class GCNClassifier(nn.Module):
    """Two-layer graph convolutional node classifier."""

    def __init__(self, input_dim: int, hidden_dim: int = 32, dropout: float = 0.25):
        super().__init__()
        self.conv1 = GCNConv(input_dim, hidden_dim)
        self.conv2 = GCNConv(hidden_dim, 2)
        self.dropout = dropout

    def forward(self, x, edge_index):
        x = self.conv1(x, edge_index)
        x = F.relu(x)
        x = F.dropout(x, p=self.dropout, training=self.training)
        return self.conv2(x, edge_index)


class GATClassifier(nn.Module):
    """Legacy GAT model kept for loading checkpoints created before edge-aware GAT."""

    def __init__(self, input_dim: int, hidden_dim: int = 32, dropout: float = 0.25):
        super().__init__()
        heads = 4
        head_dim = max(4, hidden_dim // heads)
        self.conv1 = GATConv(input_dim, head_dim, heads=heads, dropout=dropout)
        self.conv2 = GATConv(head_dim * heads, 2, heads=1, concat=False, dropout=dropout)
        self.dropout = dropout

    def forward(self, x, edge_index):
        x = self.conv1(x, edge_index)
        x = F.elu(x)
        x = F.dropout(x, p=self.dropout, training=self.training)
        return self.conv2(x, edge_index)


class EdgeAwareGATClassifier(nn.Module):
    """Residual GAT that uses flow attributes on graph edges.

    The residual path preserves each host's own telemetry while attention
    aggregates the attributes and representations of its communication peers.
    """

    def __init__(
        self,
        input_dim: int,
        edge_dim: int,
        hidden_dim: int = 64,
        dropout: float = 0.30,
        heads: int = 4,
    ):
        super().__init__()
        if heads < 1:
            raise ValueError("heads must be positive")
        if hidden_dim < heads:
            raise ValueError("hidden_dim must be greater than or equal to heads")
        head_dim = max(4, hidden_dim // heads)
        self.output_dim = head_dim * heads
        self.edge_dim = edge_dim
        self.dropout = dropout
        self.conv1 = GATConv(
            input_dim,
            head_dim,
            heads=heads,
            dropout=dropout,
            edge_dim=edge_dim,
        )
        self.skip = nn.Linear(input_dim, self.output_dim, bias=False)
        self.norm = nn.LayerNorm(self.output_dim)
        self.conv2 = GATConv(
            self.output_dim,
            2,
            heads=1,
            concat=False,
            dropout=dropout,
            edge_dim=edge_dim,
        )

    def forward(self, x, edge_index, edge_attr=None):
        if edge_attr is None:
            raise ValueError("Edge-aware GAT requires edge_attr for every graph edge")
        hidden = self.conv1(x, edge_index, edge_attr=edge_attr)
        hidden = self.norm(hidden + self.skip(x))
        hidden = F.elu(hidden)
        hidden = F.dropout(hidden, p=self.dropout, training=self.training)
        return self.conv2(hidden, edge_index, edge_attr=edge_attr)


def create_model(
    model_name: str,
    input_dim: int,
    hidden_dim: int = 32,
    dropout: float = 0.25,
    heads: int = 4,
    edge_dim: int = 0,
):
    """Instantiate a supported GNN architecture.

    New GAT training passes edge_dim > 0 and receives the edge-aware model.
    A zero edge_dim keeps the original architecture available for old checkpoints.
    """
    normalized = model_name.strip().lower()
    if normalized == "gcn":
        return GCNClassifier(input_dim, hidden_dim, dropout)
    if normalized == "gat":
        if edge_dim > 0:
            return EdgeAwareGATClassifier(
                input_dim,
                edge_dim=edge_dim,
                hidden_dim=hidden_dim,
                dropout=dropout,
                heads=heads,
            )
        return GATClassifier(input_dim, hidden_dim, dropout)
    raise ValueError(f"Unsupported GNN model: {model_name}. Choose gcn or gat.")
