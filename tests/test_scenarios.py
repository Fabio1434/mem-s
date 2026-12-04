import csv

import pytest

from simulation import scenario_client, scenarios


class FakeHost:
    def __init__(self, name, ip, log):
        self.name, self._ip, self.log = name, ip, log

    def IP(self):
        return self._ip

    def cmd(self, command):
        self.log.append((self.name, command))
        return ""


class FakeNet:
    def __init__(self):
        self.log = []
        self.hosts = [FakeHost(f"h{i}", f"10.0.0.{i}", self.log) for i in range(1, 6)]

    def get(self, name):
        return next(h for h in self.hosts if h.name == name)


@pytest.fixture()
def lab(tmp_path, monkeypatch):
    monkeypatch.setattr(scenarios, "LABELS_PATH", tmp_path / "labels.csv")
    monkeypatch.setattr(scenarios.time, "sleep", lambda _s: None)
    monkeypatch.setenv("GNN_SDN_APT_GAP", "1")
    return FakeNet(), tmp_path / "labels.csv"


def test_apt_slow_runs_four_labeled_bounded_stages(lab):
    net, labels = lab
    assert "4 stages" in scenarios.run_scenario(net, "apt_slow")
    rows = list(csv.DictReader(labels.open()))
    names = [r["scenario"] for r in rows]
    assert names == ["apt_stage1_slow_discovery", "apt_stage2_c2_beacon",
                     "apt_stage3_lateral_movement", "apt_stage3_lateral_movement",
                     "apt_stage4_exfiltration"]
    assert all(r["label"] == "1" for r in rows)
    commands = " ".join(command for _, command in net.log)
    assert "10.0.0.2" in commands and "beacon --target 10.0.0.5" in commands
    assert "--ports 445" in commands and "--bytes 262144" in commands
    assert "10.0.0.5" in commands and "8.8.8." not in commands  # nothing leaves the lab subnet


def test_stage_gap_is_clamped(monkeypatch):
    monkeypatch.setenv("GNN_SDN_APT_GAP", "99999")
    assert scenarios._stage_gap() == 120.0
    monkeypatch.setenv("GNN_SDN_APT_GAP", "garbage")
    assert scenarios._stage_gap() == 30.0


def test_beacon_generator_is_bounded_and_lab_only():
    with pytest.raises(ValueError):
        scenario_client.beacon("8.8.8.8", 443, 3, 5.0, 0.1)
    with pytest.raises(ValueError):
        scenario_client.beacon("10.0.0.2", 443, scenario_client.MAX_BEACONS + 1, 5.0, 0.1)
    with pytest.raises(ValueError):
        scenario_client.beacon("10.0.0.2", 443, 3, 0.1, 0.1)
    with pytest.raises(ValueError):
        scenario_client.beacon("10.0.0.2", 443, 3, 5.0, 0.9)


def test_unknown_scenario_lists_apt_slow(lab):
    net, _ = lab
    assert "apt_slow" in scenarios.run_scenario(net, "nope")


def test_benign_mix_is_reproducible_labeled_benign_and_lab_only(lab, monkeypatch):
    net, labels = lab
    monkeypatch.setenv("GNN_SDN_BENIGN_GAP", "1")
    assert "12 requests" in scenarios.run_scenario(net, "benign_mix")
    rows = list(csv.DictReader(labels.open()))
    assert [r["label"] for r in rows] == ["0", "0"] and {r["scenario"] for r in rows} == {"benign_mix"}
    sends = [c for _, c in net.log if " send " in c]
    assert len(sends) == 12 and all("10.0.0.2" in c for c in sends)

    net2 = FakeNet()
    scenarios.run_scenario(net2, "benign_mix")
    assert [c for _, c in net2.log if " send " in c] == sends  # fixed seed -> same sizes


def test_scenario_names_map_to_the_rules_that_can_detect_them():
    from gnn_sdn_apt.attack_mapping import rules_expected_for

    assert rules_expected_for("apt_stage2_c2_beacon") == {"SDN-C2-BEACON-001"}
    assert "SDN-RECON-SLOW-001" in rules_expected_for("controlled_reconnaissance")
    assert rules_expected_for("something_unknown") is None
