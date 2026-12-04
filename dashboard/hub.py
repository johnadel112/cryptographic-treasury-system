"""Central public demonstration hub. Never authenticates as a member."""
import json
import os
from pathlib import Path
import sys
from datetime import datetime, timezone
BASE = Path(__file__).resolve().parents[1]
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))
import streamlit as st
from dashboard.laboratory import (read_status, submit, run_root, LogTail, events,
                                  export_evidence, progress_reports)
from treasury.attack_catalog import SCENARIOS, ROLES
from dashboard.attack_views import observations, render, terminals, comparison

st.set_page_config(page_title="Treasury | Five-member dashboard", page_icon="T", layout="wide")
st.markdown("""<style>
.block-container{max-width:1280px;padding-top:1.5rem;padding-bottom:2rem;}
h1,h2,h3{letter-spacing:-.025em;}
[data-testid="stSidebar"]{background:#111e32;}
[data-testid="stSidebar"] *{color:#e2e8f0;}
[data-testid="stMetric"]{border:1px solid #334155;border-radius:8px;padding:12px;}
[data-testid="stCode"]{max-height:390px;overflow:auto;}
</style>""", unsafe_allow_html=True)
root_value = os.environ.get("TREASURY_LAB_ROOT")
if not root_value:
    st.error("Start the complete system with start_demo.cmd.")
    st.stop()
root = Path(root_value)
attack_root = root / "attack-lab"
with st.sidebar:
    st.markdown("## TREASURY LAB")
    st.caption("ICS505 / LOCAL EVALUATION")
    page = st.radio("Navigation", ["Overview", "Member Workspaces", "Guided Demonstration",
        "Live Attack Laboratory", "Recorded Evidence", "Evaluation Controls"], key="hub_page")
    st.divider()
    st.caption("Five independent owners. One secure treasury. Isolated educational attacks.")
st.caption("CRYPTOGRAPHIC TREASURY / " + page.upper())

def request_launch(name):
    if name not in ("M1", "M2", "M3", "M4", "M5"):
        raise ValueError("invalid member")
    (root / "control" / ("launch-" + name)).touch()


@st.fragment(run_every=2)
def cards():
    try:
        status = json.loads((root / "lab.json").read_text("utf-8"))
        fresh = (datetime.now(timezone.utc) - datetime.fromisoformat(status["updated"])).total_seconds() < 8
    except (OSError, ValueError, KeyError):
        st.warning("Waiting for the demonstration launcher. Keep its terminal running.")
        return
    if not fresh:
        st.warning("The launcher is not responding. Restart start_demo.cmd; the existing runtime is preserved.")
    if not status["server_running"]:
        st.error("Treasury server is stopped. Restart the lab from its terminal.")
    st.caption(f"Shared treasury: 127.0.0.1:{status['server_port']} | 3 valid contributions required | Workspace availability refreshes every 2 seconds")
    columns = st.columns(5)
    for column, member in zip(columns, status["members"]):
        name = member["name"]
        with column, st.container(border=True):
            st.subheader(name)
            running = fresh and member["running"]
            ready = running and member["ready"]
            st.caption("Running" if ready else "Starting..." if running else "Stopped / unavailable")
            st.write(f"Port {member['port']}")
            st.link_button(f"Open {name}", f"http://127.0.0.1:{member['port']}", disabled=not ready, type="primary", width="stretch")
            if st.button(f"Launch {name}", disabled=running or not fresh, width="stretch"):
                request_launch(name)
                st.info("Launch requested. The Open button will become available shortly.")
    if st.button("Launch all stopped workspaces", disabled=not fresh):
        for member in status["members"]:
            if not member["running"]:
                request_launch(member["name"])
        st.success("Requested. Running workspaces are kept unchanged.")



def control(action, scenario=None, mode=None):
    try:
        submit(attack_root, action, scenario, mode, st.session_state.get("capture_live", False))
        st.session_state.control_notice = "Request submitted. Waiting for supervisor."
    except (OSError, ValueError) as exc:
        st.session_state.control_notice = str(exc)


def prepare_export(run_id):
    try:
        st.session_state.evidence_download = (run_id, export_evidence(attack_root, run_id))
    except (OSError, ValueError) as exc:
        st.session_state.control_notice = str(exc)


def presenter():
    st.title("Present the real protocol.")
    st.write("Use the member tabs for every login, ballot and contribution. This guide only reads public progress reports published by those tabs.")
    stage = st.selectbox("Evaluation segment", ["1 / Channel and login / 2 min", "2 / Threshold vault / 3 min",
        "3 / Private vote / 3 min", "4 / A1 and A5 / 4 min", "5 / Bonus and questions / 3 min"])
    instructions = {
        "1": "Open M1: select Interactive Schnorr and Connect / refresh. Open M2: select Non-interactive Schnorr and Connect / refresh. Show Activity: each overview is a signed request. Use the transport laboratory and its capture to explain ECDH, HKDF and ciphertext after the handshake.",
        "2": "In M1 / Vault, request ONE opening. Copy its operation ID below. M1 and M3 select that ID and contribute independently: two contributions must remain collecting. M5 contributes third. In M1 retrieve and download the recovered file. Repeat with M2, M4, M5 if asked.",
        "3": "In M1 / Voting, create one spending request. All five owners select that SAME vote ID and submit their own encrypted ballots. After all five, three members contribute proofs. Show the aggregate total and decision; individual choices remain private.",
        "4": "Open Live Attack Laboratory. Run A1 both: explain the disabled handshake signatures, show Mallory disclosure and signed-request rejection, then secure handshake rejection. Run A5 both: show failed recovery, rejection of M3, and recovery with M4. Export matching logs and captures.",
        "5": "Select A7 or A3 as the bonus. Explain A7's deliberately weak carrier in both modes, or repeat A3 to report actual attempt counts. Keep Wireshark ready for Follow TCP Stream and examiner questions."
    }
    st.info(instructions[stage[0]])
    cards()
    @st.fragment(run_every=3)
    def public_progress():
        reports = progress_reports(root)
        st.subheader("Member-reported operation progress")
        st.caption("Presentation aid, not an independently authenticated hub connection. Reports older than 20 seconds are marked stale. Open member tabs to update them.")
        if not reports:
            st.info("No member has published a snapshot yet.")
            return
        st.dataframe([{"Member": r["member"], "Last login": r["login"], "Updated": r["updated"],
                       "Status": "Stale" if r["stale"] else "Recent"} for r in reports], hide_index=True)
        newest = max(reports, key=lambda r: r["updated"])
        if newest["stale"]:
            st.warning("Latest operation report is stale; verify in a member workspace.")
        operations = newest["operations"]
        if not operations:
            st.info("No operations in the latest member snapshot. Create one in M1.")
        for op in reversed(operations[-5:]):
            with st.container(border=True):
                st.code(op["id"], language="text")
                st.write(f"{op['kind'].capitalize()} / {op['state']} / {op['contribution_count']} of 3 contributions")
                st.write("Verified contributors: " + (", ".join(op["contributors"]) or "None yet"))
                if op["kind"] == "vote":
                    st.write(f"Encrypted ballots: {op['ballot_count']} / 5")
                if op["state"] == "opened":
                    st.success("Next: retrieve the recovered file in a member workspace.")
                elif op["state"] == "finalized":
                    st.success(f"Aggregate yes count: {op['total']}; approved: {op['approved']}")
                elif op["state"] == "voting":
                    st.info("Next: remaining members submit encrypted ballots for this same ID.")
                elif op["state"] == "collecting":
                    st.info(f"Next: {3-op['contribution_count']} more independent valid contribution(s) for this ID.")
    public_progress()


def laboratory():
    st.title("Live Attack Laboratory")
    st.write("Run the existing local demonstrations with fresh identities. Expected outcomes below are explanations; observed panels fill only after execution.")
    scenario = st.selectbox("Scenario", list(SCENARIOS), format_func=lambda k: f"{k} / {SCENARIOS[k]['name']}", key="attack_scenario")
    spec = SCENARIOS[scenario]
    st.caption(f"Milestone {spec['milestone']} | {spec['classification']} | {spec['property']}")
    if scenario == "A7":
        st.warning("Both A7 modes use an unsigned-handshake carrier. The secure comparison enables ballot signatures; it is not a fully secure channel run.")
    with st.expander("Explain the security property and expected outcomes", expanded=True):
        a, b = st.columns(2)
        a.markdown("**Expected weak outcome**")
        a.write(spec["weak"])
        b.markdown("**Expected secure outcome**")
        b.write(spec["secure"])
        st.caption("Disabled control: " + spec["weakness"])
        st.write(spec["protection"])
        st.write(spec["math"])
        st.code(spec["source"], language="text")
    st.checkbox("Capture loopback traffic with detected tshark", key="capture_live")

    auto = st.toggle("Refresh live observations", value=True)
    @st.fragment(run_every=1 if auto else None)
    def execution():
        state = read_status(attack_root)
        cap = state.get("capture_capability", {})
        if cap.get("available"):
            st.caption("Capture adapter: " + cap["description"])
        else:
            st.caption("Packet capture unavailable: " + cap.get("reason", "waiting for supervisor") + ". Cryptographic runs remain available.")
        try:
            supervisor = json.loads((root / "lab.json").read_text("utf-8"))
            fresh = (datetime.now(timezone.utc) - datetime.fromisoformat(supervisor["updated"])).total_seconds() < 8
        except (OSError, ValueError, KeyError):
            fresh = False
        pending = (attack_root / "request.json").exists()
        busy = state["active"] or pending or not fresh
        a, b, c, d, e = st.columns([1, 1, 1.5, 1, 1])
        a.button("Run weak", disabled=busy or scenario == "replay", on_click=control, args=("run", scenario, "weak"), width="stretch")
        b.button("Run secure", disabled=busy, on_click=control, args=("run", scenario, "secure"), width="stretch")
        c.button("Run both and compare", disabled=busy or scenario == "replay", on_click=control, args=("run", scenario, "both"), type="primary", width="stretch")
        d.button("Stop demonstration", disabled=not state["active"] or pending, on_click=control, args=("stop",), width="stretch")
        e.button("Reset laboratory", disabled=busy, on_click=control, args=("reset",), width="stretch")
        if not fresh:
            st.error("Supervisor unavailable. Restart start_demo.cmd; no new execution is submitted.")
        st.caption(st.session_state.pop("control_notice", state["message"]))
        runs = state["runs"].get(scenario, {})
        for column, mode in zip(st.columns(2), ("weak", "secure")):
            with column, st.container(border=True):
                st.subheader("Weak mode" if mode == "weak" else "Secure comparison")
                st.caption(spec["weakness"] if mode == "weak" else spec["protection"])
                record = runs.get(mode, {})
                status = record.get("status", "Not executed")
                st.write("**Observed status: " + status + "**")
                if record.get("id"):
                    st.caption("Run " + record["id"])
                    elapsed = record.get("elapsed", 0)
                    if status == "Running":
                        elapsed = (datetime.now(timezone.utc) - datetime.fromisoformat(record["started"])).total_seconds()
                    st.metric("Elapsed", f"{elapsed:.1f} s")
                if status == "Verified":
                    if mode == "weak":
                        st.warning("Measured weak-mode result verified against the scenario contract.")
                    else:
                        st.success("Expected protection observed in the executed scenario.")
                    st.json(record["result"])
                elif status in ("Failed", "Cancelled", "Timed out"):
                    st.error("Unverified: " + record.get("error", "No result"))
                elif status == "Running":
                    st.info("Executing independent CLI processes...")
                model = observations(attack_root, record)
                render(st, scenario, mode, record, model)
                if record.get("id"):
                    measured = model.get("events", [])
                    actions = [v for v in measured if v["stage"] == "Member action returned" and v.get("result")]
                    if actions:
                        last = actions[-1]
                        st.caption(f"Latest returned action: {last['member']} / {last['action']}")
                        st.json(last["result"], expanded=True)
                    capture = record.get("capture", {})
                    st.caption("Packet capture: " + capture.get("status", "Not started"))
                    if capture.get("reason"):
                        st.caption(capture["reason"])
                    if capture.get("bytes"):
                        st.caption(f"{capture['bytes']} bytes / {capture['tcp_streams']} TCP streams / {capture['reassembled_frames']} frames")
                    if status not in ("Running", "Queued") and record.get("finished"):
                        packet_path = run_root(attack_root, record["id"]) / "traffic.pcapng"
                        if packet_path.is_file() and not packet_path.is_symlink() and packet_path.stat().st_size <= 20_000_000:
                            st.download_button("Download actual packet capture", packet_path.read_bytes(), file_name=record["id"] + ".pcapng", key="pcap_" + record["id"])
                        st.button("Prepare evidence export", key="export_"+record["id"], on_click=prepare_export, args=(record["id"],))
                        download = st.session_state.get("evidence_download")
                        if download and download[0] == record["id"]:
                            st.download_button("Download measured evidence", download[1], file_name=record["id"]+".zip", key="download_"+record["id"], mime="application/zip")
        comparison(st, scenario, runs, attack_root)
        available = {v["id"]: v for v in runs.values() if v.get("id")}
        if available:
            selected = st.selectbox("Execution to inspect", list(available), key="inspect_"+scenario)
            inspected = observations(attack_root, available[selected])
            terminals(st, attack_root, selected, inspected)
            with st.expander("Measured execution timeline", expanded=True):
                st.caption("Actual process and result events. Authentication checks appear in the matching member/server logs; they are not inferred from a diagram.")
                measured = inspected.get("events", [])
                stages = st.multiselect("Timeline event filter", sorted({v["stage"] for v in measured}), key="timeline_" + selected)
                if stages:
                    measured = [v for v in measured if v["stage"] in stages]
                st.dataframe([{"Time": v["time"], "Event": v["stage"],
                    "Details": json.dumps({k: val for k, val in v.items() if k not in ("time", "stage")})} for v in measured], hide_index=True, height=260)
        with st.expander("Wireshark and manual capture"):
            st.write("Select the loopback adapter. Start capture before Run. Live lab capture filter:")
            st.code("tcp port 15050 or tcp port 16000", language="text")
            st.write("Display filter:")
            st.code("tcp.port == 15050 || tcp.port == 16000", language="text")
            st.write("Export contains the actual pcapng when available, with matching role logs, timestamps and measured results. Missing or unverified capture does not imply cryptographic failure. For formal 5050/6000 captures, stop the normal supervisor from its terminal and follow docs/LIVE_ATTACK_LAB.md; never kill an occupied port automatically.")
    execution()


def historical():
    st.title("Recorded Evidence")
    st.info("Historical integration evidence. These files are not results from the current live laboratory.")
    scenario = st.selectbox("Recorded scenario", ["secure", "plain", "A1", "A5", "A7", "A3", "replay"])
    folder = BASE / "captures" / "integrated" / scenario
    try:
        st.json(json.loads((folder / "result.json").read_text("utf-8")))
        if (folder / "validation.json").exists():
            st.json(json.loads((folder / "validation.json").read_text("utf-8")), expanded=False)
        for capture in folder.glob("*.pcapng"):
            st.download_button("Download historical capture", capture.read_bytes(), file_name=capture.name)
        log = folder / "logs" / "server.log"
        if log.exists():
            with st.expander("Historical server log"):
                st.code(LogTail().read(log), language="text")
    except (OSError, ValueError):
        st.warning("Historical evidence unavailable; restore captures/integrated.")


if page in ("Overview", "Member Workspaces"):
    st.title("One treasury. Five independent members.")
    st.write("Open each member in its own tab. Keys and shares stay with their owners; all five connect to the same secure TCP treasury.")
    cards()
    if page == "Overview":
        st.info("Start here: open M1, M3 and M5. In M1 / Vault request one opening. In each tab select that same operation and contribute. Two contributions stay collecting; the third opens the vault. Then open all five tabs for a private vote.")
        a, b = st.columns(2)
        with a, st.container(border=True):
            st.subheader("Demonstrate the milestones")
            st.write("Guided Demonstration walks through authenticated logins, one shared vault opening and one private vote. It shows public operation IDs reported by the member workspaces.")
        with b, st.container(border=True):
            st.subheader("Test the protections live")
            st.write("Live Attack Laboratory runs A1, A5 and the supported bonus checks in fresh isolated environments. Compare actual weak and secure results, logs and captures.")
elif page == "Guided Demonstration":
    presenter()
elif page == "Live Attack Laboratory":
    laboratory()
elif page == "Recorded Evidence":
    historical()
else:
    st.title("Evaluation Controls")
    st.subheader("Fresh isolated threshold demonstration")
    st.write("Create new certificates, owner shares and vault through the original independent CLIs. Each run gets a new directory; existing evidence and the five-member treasury are preserved.")
    n = st.number_input("Members n", min_value=1, max_value=8, value=5, step=1)
    t = st.number_input("Threshold t", min_value=1, max_value=int(n), value=min(3, int(n)), step=1)
    confirmed = st.checkbox("I confirm a fresh isolated setup and authenticated CLI contributions")
    if st.button("Create fresh setup and demonstrate threshold", disabled=not confirmed):
        try:
            submit(attack_root, "threshold", n=int(n), t=int(t), confirmed=confirmed)
            st.success("Fresh setup requested. The supervisor will execute independent member processes.")
        except (OSError, ValueError) as exc:
            st.error(str(exc))
    @st.fragment(run_every=2)
    def threshold_status():
        state = read_status(attack_root)
        record = state.get("runs", {}).get("threshold", {}).get("secure", {})
        st.write("Threshold execution: " + record.get("status", "Not executed"))
        if record.get("error"):
            st.error(record["error"])
        model = observations(attack_root, record)
        render(st, "threshold", "secure", record, model)
        if record.get("result"):
            st.json(record["result"])
        if record.get("id"):
            st.caption("Isolated runtime: " + record["id"])
            terminals(st, attack_root, record["id"], model)
            if record.get("finished"):
                st.download_button("Download threshold evidence", export_evidence(attack_root, record["id"]), file_name=record["id"] + ".zip")
        if st.button("Stop threshold demonstration", disabled=not state.get("active")):
            control("stop")
    threshold_status()
    st.subheader("Original terminal workflow")
    st.code("python -m treasury.demo vault --n 4 --t 2\npython -m treasury.demo vault --n 5 --t 4\npython -m treasury.demo A1\npython -m treasury.demo A5\npython -m treasury.demo A7\npython -m treasury.demo A3", language="text")
    st.info("Official CLI workflow: server 5050 / Mallory 6000. Stop the normal treasury before those commands. The UI laboratory uses 15050 / 16000 and preserves the normal treasury.")
    st.code("start_demo.cmd", language="text")
    st.write("Start one server, the central hub and all five member workspaces. The launcher supervises isolated attacks too. Keep its terminal running.")
    st.code("start_demo.cmd --stop", language="text")
    st.write("Stops this supervisor's owned processes, including active attacks; preserves runtime data. Laboratory Reset clears the result view only and never deletes evidence or the normal treasury.")
    st.caption("Normal runtime: " + str(root))
    st.caption("Isolated runs: " + str(attack_root / "runs"))
    st.write("For a fresh examiner setup, stop first and start_demo.cmd --run-dir runtime/evaluation-new. Choose a new directory; preserve existing work.")
    st.write("Manual tasks: install Wireshark/Npcap if needed, verify loopback capture, rehearse Follow TCP Stream, record each attack, and prepare to explain or change CLI parameters for examiner inputs.")
    cards()
