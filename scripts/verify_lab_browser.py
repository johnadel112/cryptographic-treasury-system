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
            hub.goto(f"http://127.0.0.1:{lab.hub_port}", wait_until="networkidle")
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
                expect(hub.get_by_role("button", name="Launch M4", exact=True)).to_be_disabled(timeout=15000)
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
                    # Show actual member-published operation IDs before closing tabs.
                    hub.get_by_test_id("stSidebar").get_by_text("Guided Demonstration", exact=True).click()
                    hub.get_by_text("Member-reported operation progress", exact=True).wait_for()
                    hub.get_by_text("vote-1", exact=True).wait_for(timeout=15000)
                    hub.screenshot(path=str(root / "presenter.png"), full_page=True)
                for page in pages.values():
                    page.close()
                time.sleep(2)  # finish any in-flight authenticated refresh
                def digest_normal():
                    return {str(p.relative_to(lab.data)): hashlib.sha256(p.read_bytes()).hexdigest()
                            for p in lab.data.rglob("*") if p.is_file()}
                before = digest_normal()
                hub.get_by_test_id("stSidebar").get_by_text("Live Attack Laboratory", exact=True).click()
                hub.get_by_text("Capture loopback traffic with detected tshark", exact=True).click()
                results = {}
                for scenario in ("A1", "A5", "A7", "A3", "transport", "replay"):
                    if scenario != "A1":
                        hub.get_by_test_id("stSelectbox").filter(has_text="Scenario").get_by_role("combobox").click()
                        hub.get_by_role("option", name=scenario+" /", exact=False).click()
                    # Wait for the new fragment, not the previous scenario's stale buttons.
                    hub.get_by_text(SCENARIOS[scenario]["weakness"], exact=True).first.wait_for(timeout=15000)
                    button = "Run secure" if scenario == "replay" else "Run both and compare"
                    hub.get_by_role("button", name=button, exact=True).click()
                    deadline = time.monotonic() + 240
                    while time.monotonic() < deadline:
                        snapshot = read_json(root / "attack-lab" / "status.json")
                        records = snapshot["runs"].get(scenario, {})
                        if records and not snapshot["active"]:
                            break
                        assert hub.get_by_test_id("stException").count() == 0
                        time.sleep(.4)
                    else:
                        raise AssertionError("Browser demonstration timed out")
                    assert all(r["status"] == "Verified" for r in records.values()), records
                    assert any(e["stage"] == "Process started" for r in records.values() for e in r["events"])
                    print(f"Browser verified {scenario}", flush=True)
                    results[scenario] = {m: {k: r[k] for k in ("id", "status", "result", "elapsed", "capture")} for m, r in records.items()}
                    expected_panels = len(records)
                    expect(hub.get_by_text("Observed status: Verified", exact=False)).to_have_count(expected_panels, timeout=10000)
                    if scenario in ("A1", "A5", "A7", "A3"):
                        hub.get_by_test_id("stGraphVizChart").first.scroll_into_view_if_needed()
                    hub.screenshot(path=str(root / ("attack-"+scenario+".png")), full_page=True)
                    assert hub.locator('[data-testid="stGraphVizChart"]').count() >= (2 if scenario in ("A1", "A5", "A7", "A3") else 0)
                    expect(hub.get_by_role("heading", name="Live terminal inspector")).to_be_visible()
                    if scenario == "A7":
                        expect(hub.get_by_role("heading", name="Measured aggregate yes totals")).to_be_visible()
                    if scenario == "A3":
                        expect(hub.get_by_role("heading", name="Repeated-run observations")).to_be_visible()
                    if scenario == "A5":
                        hub.get_by_role("button", name="Prepare evidence export", exact=True).last.click()
                        with hub.expect_download() as downloaded:
                            hub.get_by_role("button", name="Download measured evidence", exact=True).click()
                        with zipfile.ZipFile(downloaded.value.path()) as bundle:
                            assert json.loads(bundle.read("result.json"))["secure"].startswith("M3 rejected")
                            assert not any("data/" in n or n.endswith(".secret") for n in bundle.namelist())
                hub.get_by_test_id("stSidebar").get_by_text("Evaluation Controls", exact=True).click()
                fresh = hub.get_by_role("button", name="Create fresh setup and demonstrate threshold")
                expect(fresh).to_be_disabled()
                hub.get_by_role("spinbutton", name="Members n", exact=True).fill("4")
                hub.get_by_role("spinbutton", name="Members n", exact=True).press("Enter")
                hub.get_by_role("spinbutton", name="Threshold t", exact=True).fill("2")
                hub.get_by_role("spinbutton", name="Threshold t", exact=True).press("Enter")
                hub.get_by_text("I confirm a fresh isolated setup and authenticated CLI contributions", exact=True).click()
                fresh.click()
                hub.get_by_text("Threshold execution: Verified", exact=True).wait_for(timeout=180000)
                assert hub.get_by_test_id("stException").count() == 0
                threshold_record = read_json(root / "attack-lab" / "status.json")["runs"]["threshold"]["secure"]
                assert threshold_record["result"]["n"] == 4 and threshold_record["result"]["t"] == 2
                hub.screenshot(path=str(root / "threshold.png"), full_page=True)
                hub.get_by_test_id("stSidebar").get_by_text("Live Attack Laboratory", exact=True).click()
                # Real user Stop -> cancellation, then Reset -> empty measured view.
                hub.get_by_test_id("stSelectbox").filter(has_text="Scenario").get_by_role("combobox").click()
                hub.get_by_role("option", name="A3 /", exact=False).click()
                hub.get_by_text(SCENARIOS["A3"]["weakness"], exact=True).first.wait_for(timeout=15000)
                hub.get_by_role("button", name="Run both and compare", exact=True).click()
                stop = hub.get_by_role("button", name="Stop demonstration", exact=True)
                expect(stop).to_be_enabled(timeout=15000)
                stop.click()
                reset = hub.get_by_role("button", name="Reset laboratory", exact=True)
                expect(reset).to_be_enabled(timeout=30000)
                snapshot = read_json(root / "attack-lab" / "status.json")
                assert all(r["status"] == "Cancelled" for r in snapshot["runs"]["A3"].values())
                reset.click()
                expect(hub.get_by_text("Observed status: Not executed", exact=False)).to_have_count(2, timeout=10000)
                assert digest_normal() == before
                hub.get_by_test_id("stSidebar").get_by_text("Recorded Evidence", exact=True).click()
                hub.get_by_text("Historical integration evidence.", exact=False).wait_for()
                assert hub.get_by_test_id("stException").count() == 0
                attack_report = dict(results=results, cancellation=True, reset=True, normal_state_unchanged=True,
                    evidence_export=True, presenter_public_ids=not args.attacks_only, historical_evidence=True, threshold_2_of_4=True, dedicated_diagrams=True, role_tabs=True)
            browser.close()
        result = {"created_utc": datetime.now(timezone.utc).isoformat(), "workspaces": 5,
                  "independent_processes": 7, "same_opening": True, "two_insufficient": True,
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
