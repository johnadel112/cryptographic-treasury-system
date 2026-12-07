import hashlib
import json
import time
import pytest
from pathlib import Path
from dashboard.evaluation import request_setup, outcome, NAVIGATION
from treasury.lab import Lab
from test_lab import free_ports


def test_setup_requires_confirmation_and_exclusive_request(tmp_path):
    (tmp_path / "control").mkdir()
    with pytest.raises(ValueError):
        request_setup(tmp_path, "data", False)
    request_setup(tmp_path, "data", True)
    with pytest.raises(ValueError, match="pending"):
        request_setup(tmp_path, "data", True)
    assert json.loads((tmp_path / "control/setup-request.json").read_text()) == dict(action="fresh-setup", generation="data", confirmed=True)


def test_no_expected_result_is_an_observation():
    for scenario in ("A1", "A5", "A7", "A3"):
        assert outcome(scenario, "weak", {}) == "No verified result yet."
        assert outcome(scenario, "secure", {"status": "Failed", "error": "interrupted"}) == "interrupted"
    assert sum(map(len, NAVIGATION.values())) == 9


def test_fresh_setup_preserves_old_runtime_and_restarts_five_owners(tmp_path, monkeypatch):
    base = free_ports()
    lab = Lab(tmp_path, server_port=base, hub_port=base+1, member_base=base+2)
    try:
        lab.start()
        old_data = lab.data
        before = {str(p.relative_to(old_data)): hashlib.sha256(p.read_bytes()).hexdigest() for p in old_data.rglob("*") if p.is_file()}
        old_pids = {name: p.pid for name, p in lab.processes.items()}
        for invalid in (dict(action="fresh-setup", confirmed=False, generation="data"), dict(action="fresh-setup", confirmed=True, generation="../../elsewhere"), dict(action="fresh-setup", confirmed=True, generation="data", host="example.com")):
            with pytest.raises(ValueError):
                lab.fresh_setup(invalid)
        request_setup(tmp_path, "data", True)
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline and (lab.data == old_data or lab.replacing):
            time.sleep(.1)
        assert lab.setup_state["status"] == "Ready", lab.setup_state
        assert lab.data != old_data
        assert old_pids["hub"] == lab.processes["hub"].pid
        assert all(old_pids[name] != lab.processes[name].pid for name in ("server", "M1", "M2", "M3", "M4", "M5"))
        assert before == {str(p.relative_to(old_data)): hashlib.sha256(p.read_bytes()).hexdigest() for p in old_data.rglob("*") if p.is_file()}
        assert Lab(tmp_path).data == lab.data
        assert all(e["status"] == "Completed" for e in lab.setup_state["events"])
        with pytest.raises(ValueError):
            lab.fresh_setup(dict(action="fresh-setup", confirmed=True, generation="data"))
        previous = lab.data
        def fail(data=None):
            raise RuntimeError("test provisioning failure")
        monkeypatch.setattr(lab, "setup", fail)
        lab.fresh_setup(dict(action="fresh-setup", confirmed=True, generation=previous.relative_to(tmp_path).as_posix()))
        lab.setup_thread.join(timeout=10)
        assert lab.setup_state["status"] == "Failed"
        assert lab.data == previous and lab.processes["server"].poll() is None
    finally:
        lab.stop()


def test_runtime_pointer_cannot_escape(tmp_path):
    (tmp_path / "active-data.json").write_text(json.dumps({"data": "../private"}))
    with pytest.raises(ValueError):
        Lab(tmp_path)


def test_member_observations_belong_to_active_generation(tmp_path, monkeypatch):
    from dashboard.laboratory import publish_progress, progress_reports
    monkeypatch.delenv("TREASURY_LAB_GENERATION", raising=False)
    publish_progress(tmp_path, "M1", {"operations": []}, "interactive")
    assert len(progress_reports(tmp_path)) == 1
    generation = "generations/" + "a" * 16 + "/data"
    (tmp_path / "active-data.json").write_text(json.dumps({"data": generation}))
    assert progress_reports(tmp_path) == []
    monkeypatch.setenv("TREASURY_LAB_GENERATION", generation)
    publish_progress(tmp_path, "M1", {"operations": []}, "interactive")
    assert progress_reports(tmp_path)[0]["generation"] == generation


def test_threshold_form_submits_both_selected_values(tmp_path, monkeypatch):
    from streamlit.testing.v1 import AppTest
    from treasury.lab import BASE
    monkeypatch.setenv("TREASURY_LAB_ROOT", str(tmp_path))
    (tmp_path / "attack-lab").mkdir()
    app = AppTest.from_file(str(BASE / "dashboard/hub.py"), default_timeout=30).run()
    app.button(key="nav_M2 - Threshold Vault").click().run()
    app.number_input(key="threshold_n").set_value(5)
    app.number_input(key="threshold_t").set_value(4)
    next(c for c in app.checkbox if c.label == "Confirm a fresh isolated threshold demonstration").set_value(True)
    next(b for b in app.button if b.label == "Run threshold demonstration").click().run()
    assert not app.exception
    request = json.loads((tmp_path / "attack-lab/request.json").read_text())
    assert request == dict(action="threshold", n=5, t=4, confirmed=True)
