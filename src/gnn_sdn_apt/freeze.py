"""Freeze a dataset (capture, annotations, config) with checksums and provenance.

A frozen dataset is read-only and described by ``manifest.json``; ``verify`` detects
any later modification. This supports the protocol rule "freeze before training".
"""
from __future__ import annotations

import csv
import hashlib
import json
import platform
import shutil
import subprocess
from datetime import datetime, timezone
from importlib import metadata
from pathlib import Path
from typing import Any

MANIFEST = "manifest.json"
PACKAGES = ("numpy", "pandas", "networkx", "scikit-learn", "torch", "torch-geometric", "PyYAML")


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _git_state(root: Path) -> dict[str, Any]:
    def run(*args: str) -> str | None:
        try:
            return subprocess.run(
                ["git", *args], cwd=root, capture_output=True, text=True, timeout=10, check=True,
            ).stdout.strip()
        except (OSError, subprocess.SubprocessError):
            return None

    commit = run("rev-parse", "HEAD")
    status = run("status", "--porcelain")
    return {"commit": commit, "dirty": bool(status) if status is not None else None}


def _versions() -> dict[str, str | None]:
    found: dict[str, str | None] = {}
    for name in PACKAGES:
        try:
            found[name] = metadata.version(name)
        except metadata.PackageNotFoundError:
            found[name] = None
    return found


def _capture_stats(raw: Path, labels: Path) -> dict[str, Any]:
    with raw.open("r", encoding="utf-8", newline="") as handle:
        stamps = [float(r["timestamp"]) for r in csv.DictReader(handle) if r.get("timestamp")]
    with labels.open("r", encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    by_scenario: dict[str, int] = {}
    for row in rows:
        by_scenario[row["scenario"]] = by_scenario.get(row["scenario"], 0) + 1
    return {
        "raw_rows": len(stamps),
        "time_start": min(stamps) if stamps else None,
        "time_end": max(stamps) if stamps else None,
        "annotation_rows": len(rows),
        "annotation_label_counts": {
            str(label): sum(1 for r in rows if r["label"] == str(label)) for label in (0, 1)},
        "annotation_scenarios": by_scenario,
    }


def freeze_dataset(
    raw: str | Path, labels: str | Path, config: str | Path, out_dir: str | Path,
    *, note: str = "", repo_root: str | Path = ".",
) -> dict[str, Any]:
    """Copy inputs into ``out_dir``, make them read-only and write the manifest."""
    target = Path(out_dir)
    if (target / MANIFEST).exists():
        raise FileExistsError(f"{target} is already frozen; choose a new directory")
    sources = {"raw": Path(raw), "labels": Path(labels), "config": Path(config)}
    for name, path in sources.items():
        if not path.is_file():
            raise FileNotFoundError(f"{name} file not found: {path}")
    target.mkdir(parents=True, exist_ok=True)
    files: dict[str, dict[str, Any]] = {}
    for name, path in sources.items():
        copy = target / path.name
        shutil.copy2(path, copy)
        copy.chmod(0o444)
        files[name] = {"file": copy.name, "sha256": _sha256(copy), "bytes": copy.stat().st_size}
    manifest = {
        "frozen_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "note": note,
        "files": files,
        "capture": _capture_stats(target / files["raw"]["file"], target / files["labels"]["file"]),
        "code": _git_state(Path(repo_root)),
        "python": platform.python_version(),
        "packages": _versions(),
    }
    manifest_path = target / MANIFEST
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    manifest_path.chmod(0o444)
    return manifest


def verify_dataset(directory: str | Path) -> dict[str, Any]:
    """Recompute checksums; ``ok`` is False if any file changed or is missing."""
    root = Path(directory)
    manifest_path = root / MANIFEST
    if not manifest_path.is_file():
        raise FileNotFoundError(f"no {MANIFEST} in {root}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    problems = []
    for name, info in manifest["files"].items():
        path = root / info["file"]
        if not path.is_file():
            problems.append(f"{name}: missing {info['file']}")
        elif _sha256(path) != info["sha256"]:
            problems.append(f"{name}: checksum mismatch for {info['file']}")
    return {"ok": not problems, "problems": problems, "frozen_at": manifest["frozen_at"]}
