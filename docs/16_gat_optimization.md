# GAT optimization and fair RF comparison

## What changed

The GAT path now consumes the five edge attributes produced by the graph builder:

- packet-count delta;
- byte-count delta;
- packet rate;
- byte rate;
- flow duration.

Each observed directed communication is represented in both message-passing directions. The same edge attributes are attached to the forward and reverse message edges. GAT uses an edge-aware attention layer and a residual projection of the host's own features. GCN remains the graph-convolution comparison model.

Training also includes:

- node and edge standardization fitted on training snapshots only;
- inverse-frequency class weights calculated from training labels only;
- gradient clipping;
- early stopping on chronological validation loss;
- threshold calibration on validation data only;
- reproducible random seeds;
- explicit train, validation and test timestamps in each report.

Random Forest no longer falls back to a random node-level split when a chronological split is not possible. It now stops with an explanation. This avoids placing correlated nodes from one time snapshot in both training and test sets.

## Recommended experimental sequence

Run from the repository root with the virtual environment activated.

```bash
python -m pip install -e ".[ml,dev]"

# Prepare one frozen, annotated capture before all comparisons.
gnn-sdn-apt prepare
gnn-sdn-apt inspect
gnn-sdn-apt freeze-dataset --out-dir data/frozen/gat_comparison --note "same capture for RF, GCN and edge-aware GAT"
gnn-sdn-apt verify-dataset --dir data/frozen/gat_comparison
```

Use the same generated graph file and the same chronological split for every model. Do not alter the raw capture, labels, graph window, or feature schema between runs.

Train the baseline:

```bash
gnn-sdn-apt train-baseline --calibrate-threshold \
  --model-out models/checkpoints/baseline.joblib \
  --report-out reports/baseline_metrics.json
```

Run a small, predefined GAT validation sweep. Give each candidate a different checkpoint and report path so that results are not overwritten:

```bash
# Candidate A
gnn-sdn-apt train-gnn --model gat --epochs 200 --learning-rate 0.001 \
  --hidden-dim 64 --heads 4 --dropout 0.30 --weight-decay 0.0005 \
  --patience 25 --seed 42 --calibrate-threshold \
  --model-out models/checkpoints/gat_candidate_a.pt \
  --report-out reports/gat_candidate_a.json

# Candidate B
gnn-sdn-apt train-gnn --model gat --epochs 200 --learning-rate 0.0005 \
  --hidden-dim 128 --heads 4 --dropout 0.35 --weight-decay 0.001 \
  --patience 25 --seed 42 --calibrate-threshold \
  --model-out models/checkpoints/gat_candidate_b.pt \
  --report-out reports/gat_candidate_b.json

# Candidate C
gnn-sdn-apt train-gnn --model gat --epochs 200 --learning-rate 0.001 \
  --hidden-dim 64 --heads 2 --dropout 0.25 --weight-decay 0.0005 \
  --patience 25 --seed 42 --calibrate-threshold \
  --model-out models/checkpoints/gat_candidate_c.pt \
  --report-out reports/gat_candidate_c.json
```

Select a candidate using only `validation_metrics.validation_f1` and the validation loss/epoch. Do not choose a candidate using its test F1, test recall, or test confusion matrix. Once the hyperparameters are fixed, train the selected configuration once using the canonical paths:

```bash
gnn-sdn-apt train-gnn --model gat --epochs 200 --learning-rate 0.001 \
  --hidden-dim 64 --heads 4 --dropout 0.30 --weight-decay 0.0005 \
  --patience 25 --seed 42 --calibrate-threshold \
  --model-out models/checkpoints/gat.pt \
  --report-out reports/gat_metrics.json
```

Train GCN on the same capture and chronological partition for the third comparison:

```bash
gnn-sdn-apt train-gnn --model gcn --epochs 200 --learning-rate 0.001 \
  --hidden-dim 64 --dropout 0.30 --weight-decay 0.0005 \
  --patience 25 --seed 42 --calibrate-threshold \
  --model-out models/checkpoints/gcn.pt \
  --report-out reports/gcn_metrics.json
```

Generate the final comparison:

```bash
gnn-sdn-apt compare --markdown reports/model_comparison.md
```

The report now includes the test timestamps and a `same_test_partition` indicator. A comparison with different or missing test timestamps is explicitly marked as not directly comparable.

## How to interpret the outcome

A higher GAT F1-score is not sufficient by itself. Assess precision, recall, false-positive rate, false-negative rate, confusion matrix, validation-selected threshold and the number of test observations. Also inspect results by scenario, especially slow reconnaissance, periodic beaconing, lateral movement and exfiltration.

A claim that GAT is better than Random Forest is justified only when all models were trained and evaluated on the same chronological partitions and the advantage is stable across repeated seeds or independent capture sessions. If GAT is better only on the APT-like scenarios, state that narrower result rather than claiming general superiority.

The optimization is an experimental attempt, not a guarantee that GAT will outperform Random Forest. Keep Random Forest as the operational default until the final comparison supports changing the production/lab detection configuration.
