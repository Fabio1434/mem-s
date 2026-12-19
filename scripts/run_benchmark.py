#!/usr/bin/env python3
"""Run the fair multi-seed RF vs GCN/GAT benchmark on SYNTHETIC scenarios.

    python scripts/run_benchmark.py --seeds 0 1 2 3 4 --output-dir reports/benchmark

Each (scenario, seed) result is cached in <output-dir>/cache/, so an interrupted
run resumes where it stopped. Use ``--max-jobs N`` to bound one invocation.
The ablations (no edges / shuffled edges) are only run for the relational scenario.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from gnn_sdn_apt import benchmark as bench


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scenarios", nargs="+", default=["relational", "tabular"])
    parser.add_argument("--seeds", nargs="+", type=int, default=[0, 1, 2, 3, 4])
    parser.add_argument("--windows", type=int, default=500)
    parser.add_argument("--output-dir", type=Path, default=Path("reports/benchmark"))
    parser.add_argument("--max-jobs", type=int, default=None)
    parser.add_argument("--refresh", nargs="+", default=None, help="recompute only these models inside existing cache entries")
    args = parser.parse_args()

    cache = args.output_dir / "cache"
    cache.mkdir(parents=True, exist_ok=True)
    done_now = 0
    for scenario in args.scenarios:
        models = [m for m in bench.MODEL_SPECS if scenario == "relational" or "ablation" not in m]
        for seed in args.seeds:
            target = cache / f"{scenario}_{seed}_{args.windows}.json"
            if args.refresh and target.exists():
                cached = json.loads(target.read_text())
                todo = [m for m in models if any(k in m for k in args.refresh)]
                if args.max_jobs is not None and done_now >= args.max_jobs:
                    break
                cached.update(bench.run_one_seed(scenario, seed, args.windows, todo))
                target.write_text(json.dumps(cached), encoding="utf-8")
                done_now += 1
                print(f"[{scenario}] seed {seed} refreshed", flush=True)
                continue
            if target.exists():
                continue
            if args.max_jobs is not None and done_now >= args.max_jobs:
                break
            result = bench.run_one_seed(scenario, seed, args.windows, models)
            target.write_text(json.dumps(result), encoding="utf-8")
            done_now += 1
            print(f"[{scenario}] seed {seed} done", flush=True)

    report = {"synthetic": True, "windows": args.windows, "seeds": args.seeds, "scenarios": {}}
    markdown = ["# Benchmark RF vs GCN/GAT (données SYNTHÉTIQUES)\n"]
    missing = 0
    for scenario in args.scenarios:
        files = [cache / f"{scenario}_{seed}_{args.windows}.json" for seed in args.seeds]
        per_seed = [json.loads(f.read_text()) for f in files if f.exists()]
        missing += len(files) - len(per_seed)
        if not per_seed:
            continue
        table = bench.summarize(per_seed, "RF + graph aggregates")
        first = next(iter(per_seed[0]))
        positives = sum(run[first]["test_positives"] for run in per_seed) / len(per_seed)
        report["scenarios"][scenario] = {"summary": table, "per_seed": per_seed}
        markdown.append(bench.to_markdown(scenario, table, len(per_seed), positives))
    (args.output_dir / "benchmark.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    (args.output_dir / "benchmark.md").write_text("\n".join(markdown), encoding="utf-8")
    print("\n".join(markdown))
    print(f"jobs still missing: {missing}")


if __name__ == "__main__":
    main()
