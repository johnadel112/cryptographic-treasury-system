import json
import time

import pytest
from dashboard.evaluation import attack_result

from dashboard.attack_views import observations, raw_log, attempt_history, severity
from dashboard.laboratory import submit
from treasury.attack_catalog import validate_threshold
from treasury.attack_lab import AttackLab
from treasury.config import G, P
from treasury.opening import make_decryption_share, verify_decryption_share


@pytest.mark.parametrize("scenario", ["A1", "A5", "A7", "A3"])
def test_reference_cards_require_verified_execution(scenario):
    for status in ("Not executed", "Queued", "Running", "Failed", "Cancelled", "Timed out"):
        for mode in ("weak", "secure"):
            headline, details = attack_result(scenario, mode, {"status": status})
            assert headline == status
            assert "Attack successful" not in " ".join(details)
            assert "Attack blocked" not in " ".join(details)


def test_a3_card_does_not_claim_failed_guesses_prove_security():
    headline, details = attack_result("A3", "secure", {"status": "Verified", "result": {"secure_rejected_attempts": 8}})
    assert headline == "No successful guess observed"
    assert any("not a proof" in line for line in details)


def test_public_proof_audit_matches_real_checks():
    share, index = 17, 3
    c1, hi = pow(G, 23, P), pow(G, share, P)
    proof = make_decryption_share(share, index, c1)
    observed = []
    assert verify_decryption_share(proof, c1, verification_key=hi, member_index=index, audit=observed.append)
    assert observed[-1]["equation_1"] is True and observed[-1]["equation_2"] is True
    proof["d_i"] = format(int(proof["d_i"], 16) * G % P, "x")
    assert not verify_decryption_share(proof, c1, verification_key=hi, member_index=index, audit=observed.append)
    assert observed[-1]["decision"] == "FAILED"
    assert not (observed[-1]["equation_1"] and observed[-1]["equation_2"])
    assert verify_decryption_share(proof, c1, verification_key=hi, member_index=index, weak="no-proof", audit=observed.append)
    assert observed[-1]["decision"] == "SKIPPED" and "equation_1" not in observed[-1]
    assert all(len(v) <= 8 for row in observed for k, v in row.items() if k not in ("decision", "member_index", "equation_1", "equation_2"))
    assert all("share" not in row and "secret" not in row for row in observed)


def test_missing_partial_logs_and_attempt_history(tmp_path):
    assert observations(tmp_path, {})["attempts"] == []
    run_id = "A3-weak-" + "a" * 16
    folder = tmp_path / "runs" / run_id
    (folder / "logs").mkdir(parents=True)
    record = dict(id=run_id, mode="weak", status="Cancelled", elapsed=2)
    (folder / "metadata.json").write_text(json.dumps(record))
    (folder / "events.jsonl").write_text('{"stage":"Member action returned","member":"M3","accepted":false}\n{"incomplete"')
    log = b"M3 A3 attempt=1 guessed=3 accepted=False\nM3 A3 attempt=2 guessed=4 accepted=False\n"
    (folder / "logs" / "M3.log").write_bytes(log)
    result = observations(tmp_path, record)
    assert len(result["attempts"]) == 2
    assert len(result["actions"]) == 1
    assert raw_log(tmp_path, run_id, "M3") == log
    assert attempt_history(tmp_path)[0]["authenticated"] is False
    with pytest.raises(ValueError):
        raw_log(tmp_path, run_id, "../data/M3")
    assert severity("proof FAILED") == "Rejection"
    assert severity("proof SKIPPED") == "Warning"


def test_unreadable_observations_are_unavailable(tmp_path, monkeypatch):
    def denied(*args):
        raise PermissionError("concurrent file access")
    monkeypatch.setattr("dashboard.attack_views.raw_log", denied)
    model = observations(tmp_path, {"id": "A1-weak-" + "a" * 16})
    assert model["unavailable"]
    assert not model["attempts"] and not model["proofs"]
    assert all(not text for text in model["logs"].values())


@pytest.mark.parametrize("n,t", [(True, 1), (4, 0), (4, 5), (9, 3), (4.0, 2)])
def test_threshold_bounds_and_confirmation(tmp_path, n, t):
    with pytest.raises(ValueError):
        validate_threshold(n, t)
    with pytest.raises(ValueError, match="Confirm"):
        submit(tmp_path, "threshold", n=4, t=2)
    assert not (tmp_path / "request.json").exists()


@pytest.mark.parametrize("n,t", [(4, 2), (5, 4)])
def test_real_isolated_threshold_controls(tmp_path, monkeypatch, n, t):
    monkeypatch.setattr("treasury.attack_lab.capture_available", lambda: {"available": False, "reason": "test"})
    manager = AttackLab(tmp_path)
    try:
        submit(tmp_path, "threshold", n=n, t=t, confirmed=True)
        manager.poll()
        deadline = time.monotonic() + 180
        while manager.thread.is_alive() and time.monotonic() < deadline:
            time.sleep(.1)
        assert not manager.thread.is_alive()
        record = manager.state["runs"]["threshold"]["secure"]
        assert record["status"] == "Verified", record
        model = observations(tmp_path, record)
        actions = [a for a in model["actions"] if a["action"] == "contribute"]
        assert all(a["result"]["state"] == "collecting" for a in actions[:-1])
        assert actions[-1]["result"]["state"] == "opened"
        assert actions[-1]["result"]["contribution_count"] == t
        assert len(model["proofs"]) == t
        assert all(p["decision"] == "OK" for p in model["proofs"])
        assert record["result"]["n"] == n
    finally:
        manager.close()


def test_threshold_request_rejects_extra_fields(tmp_path, monkeypatch):
    monkeypatch.setattr("treasury.attack_lab.capture_available", lambda: {"available": False})
    manager = AttackLab(tmp_path)
    try:
        with pytest.raises(ValueError, match="confirmed"):
            submit(tmp_path, "run", "threshold", "secure")
        (tmp_path / "request.json").write_text(json.dumps(dict(action="run", scenario="threshold", mode="secure", capture=False)))
        manager.poll()
        assert manager.thread is None
        assert "confirmed" in manager.state["message"]
        for extra in ({"host": "example.com"}, {"confirmed": False}):
            request = dict(action="threshold", n=4, t=2, confirmed=True)
            request.update(extra)
            (tmp_path / "request.json").write_text(json.dumps(request))
            manager.poll()
            assert manager.thread is None
            assert "Unapproved" in manager.state["message"]
    finally:
        manager.close()


def test_attack_views_render_unexecuted_and_failed_without_invented_results(tmp_path, monkeypatch):
    from streamlit.testing.v1 import AppTest
    from treasury.lab import BASE, atomic_json
    from treasury.attack_lab import utc
    monkeypatch.setenv("TREASURY_LAB_ROOT", str(tmp_path))
    atomic_json(tmp_path / "lab.json", dict(updated=utc(), server_running=True, server_port=5050, members=[]))
    attack_root = tmp_path / "attack-lab"
    attack_root.mkdir()
    state = dict(active=False, runs={}, message="Not executed")
    atomic_json(attack_root / "status.json", state)
    app = AppTest.from_file(str(BASE / "dashboard" / "hub.py"), default_timeout=30).run()
    app.button(key="nav_Live Attacks").click().run()
    for scenario in ("A1", "A5", "A7", "A3"):
        app.selectbox(key="attack_scenario").set_value(scenario).run()
        assert not app.exception
        assert any("Not executed" in item.value for item in app.markdown)
        state["runs"][scenario] = {"weak": dict(status="Failed", error="Test failure: no observation")}
        atomic_json(attack_root / "status.json", state)
        app.run()
        assert not app.exception
        assert any("Unverified" in item.value for item in app.error)
    app.button(key="nav_Founder Setup").click().run()
    assert not app.exception
    assert next(b for b in app.button if b.label == "Initialize fresh treasury").disabled
