"""Optional real-browser verification of seven independent local processes.
Install playwright in the dashboard venv, then: python scripts/verify_lab_browser.py
"""
import argparse
from datetime import datetime, timezone
import json
import hashlib
import io
import zipfile
from pathlib import Path
import secrets
import shutil
import sys
import time

BASE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BASE))
from treasury.lab import Lab
from treasury.vault import VAULT_DEFAULT_CONTENT
from treasury.attack_catalog import SCENARIOS
from dashboard.evaluation import attack_result


def read_json(path):
    # Windows can briefly deny reads while the supervisor atomically replaces a file.
    for attempt in range(40):
        try:
            return json.loads(path.read_text("utf-8"))
        except (PermissionError, json.JSONDecodeError):
            if attempt == 39:
                raise
            time.sleep(.05)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-dir", type=Path)
    parser.add_argument("--server-port", type=int, default=6050)
    parser.add_argument("--hub-port", type=int, default=8600)
    parser.add_argument("--member-base-port", type=int, default=8601)
    parser.add_argument("--browser", help="Optional installed Chromium/Edge executable")
    parser.add_argument("--attack-lab", action="store_true", help="also verify live attack controls and normal-state preservation")
    parser.add_argument("--attacks-only", action="store_true", help="verify laboratory controls without repeating the member-workspace walkthrough")
    args = parser.parse_args()
    if args.attacks_only:
        args.attack_lab = True
    from playwright.sync_api import sync_playwright, expect
    root = args.run_dir or BASE / "runtime" / ("lab-browser-" + secrets.token_hex(5))
    if root.exists():
        parser.error("verification requires a new run directory")
    lab = Lab(root, server_port=args.server_port, hub_port=args.hub_port, member_base=args.member_base_port)
    executable = args.browser
    if not executable:
        for candidate in [r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                          shutil.which("chromium"), shutil.which("google-chrome")]:
            if candidate and Path(candidate).exists():
                executable = candidate
                break
    try:
        lab.start()
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True, **({"executable_path": executable} if executable else {}))
            hub = browser.new_page(viewport={"width": 1440, "height": 1000})
            pages = {}
            try:
                hub.goto(f"http://127.0.0.1:{lab.hub_port}", wait_until="networkidle")
                def navigate(label):
                    hub.get_by_test_id("stSidebar").get_by_role("button", name=label, exact=True).click()
                    hub.get_by_role("heading", name=label, exact=True).wait_for(timeout=15000)
                navigate("Founder Setup")
                old_data = lab.data
                old_hashes = {str(p.relative_to(old_data)): hashlib.sha256(p.read_bytes()).hexdigest() for p in old_data.rglob("*") if p.is_file()}
                initialize = hub.get_by_role("button", name="Initialize fresh treasury", exact=True)
                expect(initialize).to_be_disabled()
                hub.get_by_text("I confirm switching all five workspaces to a fresh treasury", exact=True).click()
                initialize.click()
                deadline = time.monotonic() + 90
                while time.monotonic() < deadline:
                    state = read_json(root / "lab.json")
                    if state.get("generation") != "data" and state.get("setup", {}).get("status") == "Ready" and all(m["ready"] for m in state["members"]):
                        break
                    assert hub.get_by_test_id("stException").count() == 0
                    time.sleep(.2)
                else:
                    raise AssertionError("Fresh setup did not become ready")
                assert old_hashes == {str(p.relative_to(old_data)): hashlib.sha256(p.read_bytes()).hexdigest() for p in old_data.rglob("*") if p.is_file()}
                hub.screenshot(path=str(root / "founder-setup.png"), full_page=True)
                print("Browser verified fresh setup and preserved previous runtime", flush=True)
                navigate("Member Workspaces")
                expect(hub.get_by_role("link", name="Open M5", exact=True)).to_be_visible()
                hub.screenshot(path=str(root / "hub.png"), full_page=True)
                pages = {}
                if not args.attacks_only:
                    for i in range(1, 6):
                        page = browser.new_page(viewport={"width": 1440, "height": 1000})
                        page.goto(f"http://127.0.0.1:{lab.member_base+i-1}", wait_until="networkidle")
                        page.get_by_text("Last verified snapshot:", exact=False).wait_for(timeout=30000)
                        page.get_by_test_id("stSidebar").get_by_text("Vault", exact=True).click()
                        pages[i] = page
                    pages[2].get_by_test_id("stSelectbox").filter(has_text="Login method").get_by_role("combobox").click()
                    pages[2].get_by_role("option", name="Non-interactive Schnorr", exact=True).click()
                    # Selection reruns the authenticated snapshot; don't race it with another click.
                    try:
                        pages[2].get_by_text("Authenticated as M2 / noninteractive Schnorr", exact=True).wait_for(timeout=60000)
                    except Exception:
                        pages[2].screenshot(path=str(root / "M2-failure.png"), full_page=True)
                        (root / "M2-failure.txt").write_text(pages[2].inner_text("body"), encoding="utf-8")
                        raise
                    navigate("M1 - Secure Channel and Login")
                    hub.get_by_role("heading", name="Observed now", exact=True).wait_for()
                    hub.screenshot(path=str(root / "milestone-1.png"), full_page=True)
                    navigate("Member Workspaces")
                    pages[1].get_by_role("button", name="Request vault opening").click()
                    for page in pages.values():
                        page.get_by_role("button", name="Contribute my share").wait_for(timeout=30000)
                    for i in (1, 3):
                        pages[i].get_by_role("button", name="Contribute my share").click()
                        pages[i].get_by_text("Your contribution has been accepted.", exact=True).wait_for(timeout=30000)
                    pages[2].get_by_text("Verified contributors: M1, M3", exact=True).wait_for(timeout=30000)
                    assert pages[2].get_by_role("button", name="Retrieve recovered file").count() == 0
                    pages[5].get_by_role("button", name="Contribute my share").click()
                    for page in pages.values():
                        page.get_by_role("button", name="Retrieve recovered file").wait_for(timeout=30000)
                        page.get_by_text("Verified contributors: M1, M3, M5", exact=True).wait_for(timeout=30000)
                    pages[1].get_by_role("button", name="Retrieve recovered file").click()
                    with pages[1].expect_download() as downloaded:
                        pages[1].get_by_role("button", name="Download recovered file", exact=True).click()
                    assert Path(downloaded.value.path()).read_bytes() == VAULT_DEFAULT_CONTENT
                    pages[1].screenshot(path=str(root / "opened-vault.png"), full_page=True)
                    for page in pages.values():
                        page.get_by_test_id("stSidebar").get_by_text("Voting", exact=True).click()
                    # Draft spending input is outside timed fragments and must survive polling.
                    pages[2].get_by_role("textbox", name="Reason", exact=True).fill("Unsubmitted draft stays local")
                    pages[1].get_by_role("textbox", name="Reason", exact=True).fill("Five-workspace evaluation")
                    pages[1].get_by_role("button", name="Create signed spending request").click()
                    for page in pages.values():
                        page.get_by_role("button", name="Encrypt and submit ballot").wait_for(timeout=30000)
                    pages[1].get_by_text("Approve", exact=True).click()
                    pages[1].wait_for_timeout(6000)
                    expect(pages[1].get_by_role("radio", name="Approve", exact=True)).to_be_checked()
                    expect(pages[2].get_by_role("textbox", name="Reason", exact=True)).to_have_value("Unsubmitted draft stays local")
                    for i, page in pages.items():
                        page.get_by_text("Approve" if i in (1, 3, 5) else "Reject", exact=True).click()
                        page.get_by_role("button", name="Encrypt and submit ballot").click()
                        if i < 5:
                            page.get_by_text("Your encrypted ballot has been accepted.", exact=False).wait_for(timeout=30000)
                    for page in pages.values():
                        page.get_by_role("button", name="Contribute my share").wait_for(timeout=30000)
                    for i in (2, 4, 5):
                        pages[i].get_by_role("button", name="Contribute my share").click()
                        if i != 5:
                            pages[i].get_by_text("Your contribution has been accepted.", exact=True).wait_for(timeout=30000)
                    for page in pages.values():
                        page.get_by_text("Approved", exact=True).wait_for(timeout=30000)
                        page.get_by_text("Verified contributors: M2, M4, M5", exact=True).wait_for(timeout=30000)
                        yes = page.get_by_test_id("stMetric").filter(has=page.get_by_text("Yes", exact=True))
                        expect(yes.get_by_test_id("stMetricValue")).to_have_text("3")
                        assert page.get_by_test_id("stException").count() == 0
                    pages[1].screenshot(path=str(root / "final-vote.png"), full_page=True)
                    old = lab.processes["M4"]
                    old.terminate(); old.wait(timeout=5)
                    expect(hub.get_by_role("button", name="Launch M4", exact=True)).to_be_enabled(timeout=15000)
                    hub.get_by_role("button", name="Launch M4", exact=True).click()
                    deadline = time.monotonic() + 15
                    while lab.processes["M4"].pid == old.pid and time.monotonic() < deadline:
                        time.sleep(.1)
                    assert lab.processes["M4"].pid != old.pid
                    expect(hub.get_by_role("button", name="Launch M4", exact=True)).to_have_count(0, timeout=15000)
                    # Verify it actually serves the owner again, not merely that a PID exists.
                    for attempt in range(30):
                        try:
                            pages[4].goto(f"http://127.0.0.1:{lab.member_base+3}", wait_until="networkidle")
                            break
                        except Exception:
                            if attempt == 29: raise
                            time.sleep(.2)
                    pages[4].get_by_text("Last verified snapshot:", exact=False).wait_for(timeout=30000)
                attack_report = None
                if args.attack_lab:
                    if not args.attacks_only:
                        navigate("M2 - Threshold Vault")
                        hub.get_by_text("Vault recovered.", exact=False).wait_for(timeout=15000)
                        hub.screenshot(path=str(root / "milestone-2.png"), full_page=True)
                        navigate("M3 - Private Voting")
                        hub.get_by_text("Aggregate yes count: 3; approved: True", exact=True).wait_for(timeout=15000)
                        hub.screenshot(path=str(root / "milestone-3.png"), full_page=True)
                    for page in pages.values():
                        page.close()
                    time.sleep(2)
                    def digest_normal():
                        return {str(p.relative_to(lab.data)): hashlib.sha256(p.read_bytes()).hexdigest() for p in lab.data.rglob("*") if p.is_file()}
                    before = digest_normal()
                    navigate("Live Attacks")
                    hub.get_by_text("Run options", exact=True).click()
                    hub.get_by_text("Capture loopback traffic with detected tshark", exact=True).click()
                    results = {}
                    for scenario in ("A1", "A5", "A7", "A3", "transport", "replay"):
                        if scenario in ("A5", "A7", "A3"):
                            hub.get_by_test_id("stSelectbox").filter(has_text="Scenario").get_by_role("combobox").click()
                            hub.get_by_role("option", name=scenario + " /", exact=False).click()
                        elif scenario in ("transport", "replay"):
                            if scenario == "transport":
                                navigate("Network Traffic")
                            hub.get_by_test_id("stSelectbox").filter(has_text="Traffic task").get_by_role("combobox").click()
                            hub.get_by_role("option", name="Compare plaintext and encryption" if scenario == "transport" else "Test replay rejection", exact=True).click()
                        button = hub.get_by_role("button", name="Run Both and Compare" if scenario != "replay" else "Test replay rejection", exact=True)
                        # A scenario-specific widget key prevents a click hitting an old callback.
                        expected_key = hub.locator('.st-key-compare_' + scenario)
                        expected_key.wait_for(timeout=15000)
                        button.click()
                        deadline = time.monotonic() + 240
                        while time.monotonic() < deadline:
                            snapshot = read_json(root / "attack-lab/status.json")
                            records = snapshot["runs"].get(scenario, {})
                            if records and not snapshot["active"]:
                                break
                            assert hub.get_by_test_id("stException").count() == 0
                            time.sleep(.3)
                        else:
                            raise AssertionError("Browser demonstration timed out")
                        assert all(r["status"] == "Verified" for r in records.values()), records
                        for mode, record in records.items():
                            headline, _ = attack_result(scenario, mode, record)
                            expect(hub.get_by_text(headline, exact=True).first).to_be_visible(timeout=15000)
                        results[scenario] = {m: {k: r[k] for k in ("id", "status", "result", "elapsed", "capture")} for m, r in records.items()}
                        hub.screenshot(path=str(root / ("attack-" + scenario + ".png")), full_page=True)
                        print("Browser verified " + scenario, flush=True)
                        if scenario == "A5":
                            hub.get_by_text("Wireshark packet captures", exact=True).click()
                            hub.get_by_role("button", name="Prepare evidence export", exact=True).last.click()
                            with hub.expect_download() as downloaded:
                                hub.get_by_role("button", name="Download measured evidence", exact=True).click()
                            with zipfile.ZipFile(downloaded.value.path()) as bundle:
                                assert json.loads(bundle.read("result.json"))["secure"].startswith("M3 rejected")
                                assert not any("data/" in n or n.endswith(".secret") for n in bundle.namelist())
                    navigate("M2 - Threshold Vault")
                    hub.get_by_text("Examiner challenge: a different threshold", exact=True).click()
                    hub.get_by_role("spinbutton", name="Members n", exact=True).fill("4")
                    hub.get_by_role("spinbutton", name="Threshold t", exact=True).fill("2")
                    hub.get_by_text("Confirm a fresh isolated threshold demonstration", exact=True).click()
                    hub.get_by_role("button", name="Run threshold demonstration", exact=True).click()
                    hub.get_by_text("Verified recovery with 2 of 4 members.", exact=True).wait_for(timeout=180000)
                    record = read_json(root / "attack-lab/status.json")["runs"]["threshold"]["secure"]
                    assert (record["result"]["n"], record["result"]["t"]) == (4, 2)
                    print("Browser verified 2-of-4 threshold form", flush=True)
                    navigate("Live Attacks")
                    hub.get_by_test_id("stSelectbox").filter(has_text="Scenario").get_by_role("combobox").click()
                    hub.get_by_role("option", name="A3 /", exact=False).click()
                    hub.locator('.st-key-compare_A3').wait_for()
                    hub.get_by_role("button", name="Run Both and Compare", exact=True).click()
                    hub.get_by_role("button", name="Stop", exact=True).click(timeout=15000)
                    options = hub.get_by_test_id("stExpander").filter(has=hub.get_by_text("Run options", exact=True))
                    if not options.locator("details").evaluate("el => el.open"):
                        hub.get_by_text("Run options", exact=True).click()
                    reset = hub.get_by_role("button", name="Reset laboratory", exact=True)
                    expect(reset).to_be_enabled(timeout=30000)
                    snapshot = read_json(root / "attack-lab/status.json")
                    assert all(r["status"] == "Cancelled" for r in snapshot["runs"]["A3"].values())
                    reset.click()
                    expect(hub.get_by_text("Not executed", exact=True)).to_have_count(2, timeout=15000)
                    assert digest_normal() == before
                    navigate("Evidence")
                    hub.get_by_text("Historical evidence", exact=True).click()
                    hub.get_by_text("Historical integration evidence.", exact=False).wait_for()
                    assert hub.get_by_test_id("stException").count() == 0
                    attack_report = dict(results=results, cancellation=True, reset=True, normal_state_unchanged=True,
                        evidence_export=True, threshold_2_of_4=True, historical_evidence=True)
            except Exception:
                for name, failed_page in {"hub": hub, **{str(k): v for k, v in pages.items()}}.items():
                    if not failed_page.is_closed():
                        failed_page.screenshot(path=str(root / ("failure-" + name + ".png")), full_page=True)
                        (root / ("failure-" + name + ".txt")).write_text(failed_page.inner_text("body"), encoding="utf-8")
                raise
            browser.close()
        result = {"created_utc": datetime.now(timezone.utc).isoformat(), "workspaces": 5,
                  "independent_processes": 7, "fresh_setup": True, "old_runtime_preserved": True, "same_opening": True, "two_insufficient": True,
                  "vault_contributors": ["M1", "M3", "M5"], "recovered_bytes_match": True,
                  "automatic_refresh": True, "drafts_preserved": True, "yes_count": 3,
                  "approved": True, "tally_contributors": ["M2", "M4", "M5"], "hub_relaunch": True}
        if args.attacks_only:
            result = {"created_utc": datetime.now(timezone.utc).isoformat(), "member_walkthrough": "not repeated in attacks-only run"}
        if attack_report is not None:
            result["attack_lab"] = attack_report
        (root / "browser-result.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
        print(json.dumps({"run_dir": str(root), **result}), flush=True)
    finally:
        lab.stop()


if __name__ == "__main__":
    main()
