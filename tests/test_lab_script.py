import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "lab.sh"
pytestmark = pytest.mark.skipif(shutil.which("bash") is None, reason="bash is required")


def _run(*args):
    return subprocess.run(["bash", str(SCRIPT), *args], check=False, capture_output=True, text=True, timeout=30)


def test_script_has_valid_bash_syntax():
    assert subprocess.run(["bash", "-n", str(SCRIPT)], check=False).returncode == 0


def test_help_lists_the_commands():
    result = _run("help")
    assert result.returncode == 0
    for word in ("start", "stop", "status", "A-ryu", "B-mininet"):
        assert word in result.stdout


@pytest.mark.parametrize("args, message", [
    (["start", "--model", "foo"], "baseline, gcn ou gat"),
    (["start", "--apt-gap", "abc"], "entiers"),
    (["start", "--benign-gap", "-3"], "entiers"),
    (["start", "--truc"], "option inconnue"),
])
def test_invalid_options_are_rejected_before_anything_starts(args, message):
    result = _run(*args)
    assert result.returncode == 1 and message in result.stderr


def test_unknown_command_prints_usage_and_fails():
    assert _run("nope").returncode == 2
