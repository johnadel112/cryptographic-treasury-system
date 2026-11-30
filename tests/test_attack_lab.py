"""Real CLI attack execution plus controller rejection/lifecycle regression checks."""
import io
import json
import os
from pathlib import Path
import socket
import threading
import time
import zipfile

import pytest

from dashboard.laboratory import (submit, LogTail, export_evidence, run_root,
                                 publish_progress, progress_reports, read_status)
from treasury.attack_catalog import SCENARIOS, validate_selection, validate_result
from treasury.attack_lab import AttackLab, ObservedDemo, Capture, Cancelled, PORTS
from treasury.lab import atomic_json, BASE


@pytest.fixture
def manager(tmp_path, monkeypatch):
    monkeypatch.setattr("treasury.attack_lab.capture_available", lambda: {"available": False, "reason": "test: no capture dependency"})
    instance = AttackLab(tmp_path / "attack-lab")
    yield instance
    instance.close()


def wait(manager):
    deadline = time.monotonic() + 180
    while manager.thread.is_alive() and time.monotonic() < deadline:
        manager.poll()
        time.sleep(.1)
    assert not manager.thread.is_alive(), "scenario did not finish"
    assert not manager.state["active"]


@pytest.mark.parametrize("scenario", list(SCENARIOS))
def test_real_independent_comparisons_and_safe_exports(manager, scenario, monkeypatch):
    children = []
    original_spawn = ObservedDemo.spawn
    def observe(self, *args, **kwargs):
        child = original_spawn(self, *args, **kwargs)
        children.append(child)
        return child
    monkeypatch.setattr(ObservedDemo, "spawn", observe)
    original_open = Path.open
    def guard(path, *args, **kwargs):
        if any(part in ("M1", "M2", "M3", "M4", "M5", "founder", "server") for part in path.parts):
            raise AssertionError("controller read a private owner directory")
        return original_open(path, *args, **kwargs)
    monkeypatch.setattr(Path, "open", guard)
    manager.start(scenario, "secure" if scenario == "replay" else "both", capture=True)
    with pytest.raises(ValueError, match="already running"):
        manager.start(scenario, "secure")
    wait(manager)
    runs = manager.state["runs"][scenario]
    assert len({r["id"] for r in runs.values()}) == len(runs)
    for mode, result in runs.items():
        assert result["status"] == "Verified", result.get("error")
        validate_result(scenario, mode, result["result"])
        assert result["capture"]["status"] == "Unavailable"
        assert result["events"][-1]["stage"] == "Owned processes cleaned up"
        with zipfile.ZipFile(io.BytesIO(export_evidence(manager.root, result["id"]))) as archive:
            names = archive.namelist()
            assert "result.json" in names and "logs/controller.log" in names
            assert not any("data/" in n or n.endswith((".key", ".secret", ".stdout")) for n in names)
            assert json.loads(archive.read("result.json")) == result["result"]
        if scenario == "A5":
            responses = [v for v in result["events"] if v["stage"] == "Member action returned"]
            assert any(v["result"].get("contribution_count") == 2 and v["result"].get("state") == "collecting" for v in responses)
            if mode == "secure":
                assert any(v["member"] == "M3" and not v["accepted"] for v in responses)
                assert any(v["member"] == "M4" and v["result"].get("state") == "opened" for v in responses)
    assert len({p.pid for p in children}) >= 10
    assert all(p.poll() is not None for p in children)


def test_unknown_selection_and_no_arbitrary_target(manager):
    for scenario, mode in (("../../server", "weak"), ("A5;cmd", "secure"), ("A1", "shell"), ("replay", "weak")):
        with pytest.raises(ValueError):
            manager.start(scenario, mode)
    atomic_json(manager.root / "request.json", {"action": "run", "scenario": "A1", "mode": "weak", "capture": False, "host": "example.com"})
    manager.poll()
    assert manager.thread is None
    assert "Unapproved" in manager.state["message"]
    with pytest.raises(ValueError):
        run_root(manager.root, "../../data/M1")


def test_occupied_port_does_not_terminate_listener(manager):
    with socket.socket() as sock:
        if os.name != "nt":
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", PORTS[0]))
        sock.listen()
        with pytest.raises(ValueError, match="occupied"):
            manager.start("A1", "weak")
        with socket.create_connection(("127.0.0.1", PORTS[0]), timeout=1):
            conn, _ = sock.accept()
            conn.close()
    assert manager.thread is None


def test_normal_port_overlap_rejected(manager):
    manager.forbidden_ports.add(PORTS[0])
    with pytest.raises(ValueError, match="overlap"):
        manager.start("A5", "both")


def test_atomic_requests_duplicate_and_reset(manager):
    submit(manager.root, "run", "A1", "both")
    with pytest.raises(ValueError, match="pending"):
        submit(manager.root, "run", "A5", "both")
    assert json.loads((manager.root / "request.json").read_text())["scenario"] == "A1"
    (manager.root / "request.json").unlink()
    manager.state["runs"] = {"old": {}}
    sentinel = manager.root / "preserved.txt"
    sentinel.write_text("evidence")
    submit(manager.root, "reset")
    manager.poll()
    assert not manager.state["runs"] and sentinel.read_text() == "evidence"


def test_cancellation_and_timeout_cleanup(tmp_path, monkeypatch):
    # A real owned long-lived server process is cancelled while its listener is active.
    from treasury.demo import Demo
    cancel = threading.Event()
    demo = ObservedDemo(tmp_path / "cancel", cancel)
    try:
        demo.setup()
        process = demo.server()
        cancel.set()
        with pytest.raises(Cancelled):
            demo.member()
    finally:
        demo.stop()
    assert process.poll() is not None and all(p.poll() is not None for p in demo.children)
    timeout = ObservedDemo(tmp_path / "timeout", threading.Event(), timeout=.01)
    try:
        time.sleep(.02)
        with pytest.raises(TimeoutError):
            timeout.setup()
    finally:
        timeout.stop()


def test_stop_cancelled_pair_and_timeout_status(manager):
    manager.start("A5", "both")
    submit(manager.root, "stop")
    manager.poll()
    wait(manager)
    assert all(r["status"] == "Cancelled" for r in manager.state["runs"]["A5"].values())
    manager.timeout = .001
    manager.start("A5", "secure")
    wait(manager)
    assert manager.state["runs"]["A5"]["secure"]["status"] == "Timed out"


def test_failure_is_unverified_and_capture_absence_not_fatal(manager, monkeypatch):
    def discrepant(self, mode):
        return {"scenario": "A5", "secure": "accepted cheating member"}
    monkeypatch.setattr(ObservedDemo, "a5", discrepant)
    manager.start("A5", "secure", capture=True)
    wait(manager)
    result = manager.state["runs"]["A5"]["secure"]
    assert result["status"] == "Failed" and "differs" in result["error"]
    assert "result" not in result
    assert result["capture"]["status"] == "Unavailable"


def test_live_incremental_tail_and_bounds(tmp_path):
    path = tmp_path / "server.log"
    tail = LogTail()
    path.write_bytes(b"first\npart")
    assert tail.read(path) == "first"
    offset = tail.offset
    assert tail.read(path) == "first" and tail.offset == offset
    with path.open("ab") as stream:
        stream.write(b"ial\n" + b"next\n" * 1000)
    assert tail.read(path).endswith("next") and len(tail.lines) == 160
    path.write_bytes(b"new\n")
    assert tail.read(path) == "new"


def test_public_presenter_projection_excludes_secrets(tmp_path):
    snapshot = {"operations": [{"id": "vault-example", "kind": "vault", "state": "collecting",
        "ballot_count": 0, "contribution_count": 2, "contributors": ["M1", "M3"],
        "content_hex": "PRIVATE", "proof": "PRIVATE", "ballots": {"M1": "PRIVATE"}}]}
    publish_progress(tmp_path, "M1", snapshot, "interactive")
    report = progress_reports(tmp_path)[0]
    assert not report["stale"] and report["operations"][0]["id"] == "vault-example"
    assert "PRIVATE" not in json.dumps(report)


def test_hub_reruns_do_not_launch_and_show_real_comparison(manager, tmp_path, monkeypatch):
    from streamlit.testing.v1 import AppTest
    monkeypatch.setenv("TREASURY_LAB_ROOT", str(tmp_path))
    atomic_json(tmp_path / "lab.json", {"updated": __import__("treasury.attack_lab", fromlist=["utc"]).utc(),
        "server_running": True, "server_port": 5050, "members": []})
    app = AppTest.from_file(str(BASE / "dashboard" / "hub.py"), default_timeout=30).run()
    app.radio(key="hub_page").set_value("Live Attack Laboratory").run()
    assert not app.exception
    assert any("Not executed" in item.value for item in app.markdown)
    next(b for b in app.button if b.label == "Run both and compare").click().run()
    assert (manager.root / "request.json").exists()
    request = (manager.root / "request.json").read_bytes()
    app.run(); app.run()
    assert (manager.root / "request.json").read_bytes() == request
    manager.poll()
    wait(manager)
    app.run()
    assert not app.exception
    observed = [json.loads(item.value) for item in app.json]
    assert any(item.get("login_exposed") is True for item in observed)
    assert any(item.get("secure_handshake") == "rejected" for item in observed)
    assert manager.thread and not manager.thread.is_alive()
    app.run()
    assert not (manager.root / "request.json").exists()


def test_normal_treasury_unchanged_by_attacks(manager, tmp_path, service_factory):
    from conftest import setup_test_root
    # Keep the treasury and attack evidence as siblings, as in the real launcher.
    # Hashing their shared pytest parent incorrectly counts new attack logs as
    # changes to the normal treasury.
    root = setup_test_root(tmp_path / "normal-treasury")
    app, port = service_factory(root)
    from dashboard.service import MemberDashboard, OwnerConfig
    owner = MemberDashboard(OwnerConfig("M1", root, port))
    owner.execute("open-vault")
    owner.execute("spend", amount=12, reason="preserve normal vote")
    before = {str(p.relative_to(root)): p.read_bytes() for p in root.rglob("*") if p.is_file()}
    manager.start("A5", "both")
    wait(manager)
    after = {str(p.relative_to(root)): p.read_bytes() for p in root.rglob("*") if p.is_file()}
    assert before == after
    assert manager.state["runs"]["A5"]["secure"]["status"] == "Verified"
