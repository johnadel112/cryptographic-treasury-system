"""Evaluator hub: public observations and fixed supervisor requests only."""
import json
import os
from pathlib import Path
import sys

BASE = Path(__file__).resolve().parents[1]
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))
import streamlit as st
from dashboard.laboratory import read_status, submit, run_root, LogTail, export_evidence, progress_reports
from dashboard.attack_views import observations, render, terminals, comparison
from dashboard.evaluation import NAVIGATION, MILESTONES, ATTACK_PRESENTATION, attack_result, supervisor, request_setup, outcome
from treasury.attack_catalog import SCENARIOS

st.set_page_config(page_title="Treasury | Evaluation", page_icon="T", layout="wide")
st.markdown("""<style>
.block-container{max-width:1150px;padding-top:2rem;}
[data-testid="stSidebar"]{background:#10243a;}
[data-testid="stSidebar"] button{width:100%;text-align:left;}
[data-testid="stCode"]{max-height:350px;overflow:auto;}
h1,h2,h3{letter-spacing:-.02em;}
.st-key-attack_surface{background:#101c2c;border-radius:18px;}
.st-key-attack_surface [data-testid="stVerticalBlockBorderWrapper"]{border-radius:12px;}
.st-key-compare_A1 button,.st-key-compare_A5 button,.st-key-compare_A7 button,.st-key-compare_A3 button{background:#12334a;color:#7dd3fc;border:1px solid #16415c;min-height:48px;font-weight:600;}
.st-key-attack_surface hr{margin:.65rem 0;}
</style>""", unsafe_allow_html=True)
if not os.environ.get("TREASURY_LAB_ROOT"):
    st.error("Start the system with start_demo.cmd.")
    st.stop()
root = Path(os.environ["TREASURY_LAB_ROOT"])
attack_root = root / "attack-lab"


def go(page):
    st.session_state.hub_page = page


with st.sidebar:
    st.title("Treasury")
    st.caption("15-minute evaluation")
    for group, pages in NAVIGATION.items():
        st.caption(group)
        for label in pages:
            st.button(label, key="nav_" + label, on_click=go, args=(label,),
                      type="primary" if st.session_state.get("hub_page", "Home") == label else "secondary")
page = st.session_state.get("hub_page", "Home")


def control(action, scenario=None, mode=None):
    try:
        state = supervisor(root)
        if not state["fresh"] or state.get("replacing"):
            raise ValueError("Wait for the treasury supervisor to become ready.")
        submit(attack_root, action, scenario, mode, st.session_state.get("capture_live", False))
        st.session_state.notice = "Request submitted. Waiting for the supervisor."
    except (OSError, ValueError) as exc:
        st.session_state.notice = str(exc)


def workspace_links(names=("M1", "M2", "M3", "M4", "M5")):
    state = supervisor(root)
    members = {m["name"]: m for m in state.get("members", [])}
    for column, name in zip(st.columns(len(names)), names):
        member = members.get(name, {})
        column.link_button("Open " + name, f"http://127.0.0.1:{member.get('port', 8500 + int(name[1:]))}",
                           disabled=not (state["fresh"] and member.get("ready") and not state.get("replacing")), width="stretch")


@st.fragment(run_every=2)
def workspaces():
    state = supervisor(root)
    reports = {r["member"]: r for r in progress_reports(root)}
    if not state["fresh"]:
        st.warning("Supervisor unavailable. Start start_demo.cmd to reconnect the workspaces.")
    for member in state.get("members", []):
        name = member["name"]
        with st.container(border=True):
            a, b, c = st.columns([1, 3, 1])
            a.subheader(name)
            report = reports.get(name)
            if report and not report["stale"]:
                b.write("Authenticated / " + report["login"] + " Schnorr")
            else:
                b.write("Open this workspace to verify authentication." if member["ready"] else "Workspace unavailable")
            c.link_button("Open " + name, f"http://127.0.0.1:{member['port']}", disabled=not (state["fresh"] and member["ready"] and not state.get("replacing")))
            if not member["running"]:
                if st.button("Launch " + name, disabled=not state["fresh"] or state.get("replacing", False)):
                    (root / "control" / ("launch-" + name)).touch()
    st.caption("Five separate processes and identities. Each member authenticates and submits its own actions.")


def prepare_export(run_id):
    try:
        st.session_state.evidence_download = (run_id, export_evidence(attack_root, run_id))
    except (OSError, ValueError) as exc:
        st.warning(str(exc))


def downloads(record, prefix):
    run_id = record.get("id")
    if not run_id or not record.get("finished"):
        st.caption("Downloads become available after execution and cleanup.")
        return
    st.button("Prepare evidence export", key=prefix + run_id, on_click=prepare_export, args=(run_id,))
    saved = st.session_state.get("evidence_download")
    if saved and saved[0] == run_id:
        st.download_button("Download measured evidence", saved[1], file_name=run_id + ".zip", key=prefix + "zip" + run_id)
    packet = run_root(attack_root, run_id) / "traffic.pcapng"
    if packet.is_file() and not packet.is_symlink() and packet.stat().st_size <= 20_000_000:
        st.download_button("Download actual packet capture", packet.read_bytes(), file_name=run_id + ".pcapng", key=prefix + "pcap" + run_id)
    st.caption("Capture: " + record.get("capture", {}).get("status", "Not requested"))


def attack_panel(scenario):
    spec = SCENARIOS[scenario]
    presentation = ATTACK_PRESENTATION.get(scenario)
    if presentation:
        st.subheader(presentation["title"])
        st.caption("Live execution using the original cryptographic programs")
        st.write("**Objective:** " + presentation["objective"])
    else:
        st.write("**Objective:** " + spec["property"])
    if scenario == "A7":
        st.warning("Both A7 modes use an unsigned-handshake carrier to isolate ballot signatures. The signed-ballot result is not a fully secure channel run.")
    auto = st.session_state.get("refresh_attacks", True)
    @st.fragment(run_every=1 if auto else None)
    def execution():
        state = read_status(attack_root)
        host = supervisor(root)
        pending = (attack_root / "request.json").exists()
        busy = state["active"] or pending or not host["fresh"] or host.get("replacing", False)
        st.button("Run Both and Compare" if scenario != "replay" else "Test replay rejection", type="primary", disabled=busy,
                  width="stretch", key="compare_" + scenario, on_click=control,
                  args=("run", scenario, "both" if scenario != "replay" else "secure"))
        if state["active"]:
            st.button("Stop", on_click=control, args=("stop",), disabled=pending)
        if not host["fresh"]:
            st.error("Supervisor unavailable. Restart start_demo.cmd before running a test.")
        notice = st.session_state.pop("notice", None)
        if notice:
            st.caption(notice)
        runs = state["runs"].get(scenario, {})
        modes = ("secure",) if scenario == "replay" else ("weak", "secure")
        for column, mode in zip(st.columns(len(modes)), modes):
            record = runs.get(mode, {})
            with column, st.container(border=True):
                st.markdown("**Weak version**" if mode == "weak" else "**Secure version**")
                st.caption(presentation[mode] if presentation else spec["weakness"] if mode == "weak" else spec["protection"])
                status = record.get("status", "Not executed")
                headline, details = attack_result(scenario, mode, record)
                if status == "Verified":
                    st.markdown(f":red[**{headline}**]" if mode == "weak" else f":green[**{headline}**]")
                elif status in ("Failed", "Cancelled", "Timed out"):
                    st.error("Unverified: " + record.get("error", "No result"))
                else:
                    st.markdown("**" + headline + "**")
                st.divider()
                for line in details:
                    st.write(line)
                if record.get("finished"):
                    st.caption(f"Measured duration: {record['elapsed']:.1f} seconds")
        st.markdown("**Conclusion**")
        if presentation and all(runs.get(mode, {}).get("status") == "Verified" for mode in modes):
            st.write(presentation["conclusion"])
        elif presentation:
            st.write("Run both versions to compare actual outcomes. A conclusion will appear when both executions are verified.")
        else:
            st.write("Inspect the verified results and matching evidence below.")
        with st.expander(presentation["evidence"] if presentation else "Actual execution observations"):
            for mode in modes:
                record = runs.get(mode, {})
                model = observations(attack_root, record)
                st.markdown("**" + mode.capitalize() + " version**")
                if not record.get("id"):
                    st.caption("Not executed. No observed data available.")
                    continue
                st.caption("Run " + record["id"])
                if scenario == "A1":
                    intercepted = [line for line in model["logs"].get("mallory", "").splitlines() if "A1 PLAINTEXT" in line]
                    st.code("\n".join(intercepted[-40:]) or "No intercepted application data observed in this execution.", language="text")
                elif scenario == "A3":
                    if model["attempts"]:
                        st.dataframe(model["attempts"], hide_index=True)
                    else:
                        st.caption("No completed attempts observed.")
                else:
                    st.dataframe(model["actions"], hide_index=True)
                if model["transcript"]:
                    with st.expander(mode.capitalize() + " public transcript"):
                        st.dataframe(model["transcript"], hide_index=True)
            comparison(st, scenario, runs, attack_root)
        with st.expander("Cryptographic equations"):
            st.write(spec["math"])
            for column, mode in zip(st.columns(len(modes)), modes):
                with column:
                    st.caption(mode.capitalize() + " version")
                    record = runs.get(mode, {})
                    render(st, scenario, mode, record, observations(attack_root, record))
        available = {r["id"]: r for r in runs.values() if r.get("id")}
        with st.expander("Client, server and attacker logs"):
            if available:
                selected = st.selectbox("Execution to inspect", list(available), key="inspect_" + scenario)
                model = observations(attack_root, available[selected])
                terminals(st, attack_root, selected, model)
                with st.expander("Measured execution timeline"):
                    st.dataframe(model.get("events", []), hide_index=True)
            else:
                st.caption("Run a comparison to collect genuine role logs.")
        with st.expander("Wireshark packet captures"):
            st.caption("Actual files from these executions. Capture must be enabled in Run options before starting.")
            if available:
                for mode in modes:
                    record = runs.get(mode, {})
                    if record.get("id"):
                        st.markdown("**" + mode.capitalize() + " version**")
                        downloads(record, "attack_")
                        capture = record.get("capture", {})
                        if capture.get("reason"):
                            st.caption(capture["reason"])
            else:
                st.caption("No current packet captures available.")
            st.code("tcp.port == 15050 || tcp.port == 16000", language="text")
        with st.expander("Source-code verification"):
            st.code(spec["source"], language="text")
            st.write("Protection: " + spec["protection"])
            st.caption("Expected weak outcome: " + spec["weak"])
            st.caption("Expected secure outcome: " + spec["secure"])
            for mode in modes:
                record = runs.get(mode, {})
                if record.get("result"):
                    st.json(record["result"], expanded=False)
            for reference in spec["source"].split(";"):
                relative = reference.strip().split(":", 1)[0]
                path = BASE / relative
                if relative.startswith("treasury/") and path.suffix == ".py" and path.resolve().parent == (BASE / "treasury").resolve():
                    with st.expander(relative):
                        st.code(path.read_text(encoding="utf-8"), language="python")
    execution()
    with st.expander("Run options"):
        st.checkbox("Capture loopback traffic with detected tshark", key="capture_live")
        st.toggle("Refresh live observations", value=True, key="refresh_attacks")
        @st.fragment(run_every=1)
        def extra_controls():
            state = read_status(attack_root)
            host = supervisor(root)
            busy = state["active"] or (attack_root / "request.json").exists() or not host["fresh"] or host.get("replacing", False)
            a, b, c = st.columns(3)
            a.button("Run weak", disabled=busy or scenario == "replay", on_click=control, args=("run", scenario, "weak"))
            b.button("Run secure", disabled=busy, on_click=control, args=("run", scenario, "secure"))
            c.button("Reset laboratory", disabled=busy, on_click=control, args=("reset",))
        extra_controls()


def founder_setup():
    st.title("Founder Setup")
    st.write("Create a fresh 3-of-5 treasury, then continue in the five member workspaces.")
    st.caption("Earlier keys, vaults and evidence are preserved. The five member processes reconnect to the new treasury; reload any open member tabs afterward.")
    @st.fragment(run_every=1)
    def setup_controls():
        state = supervisor(root)
        setup = state.get("setup", {})
        generation = state.get("generation")
        if st.session_state.get("confirmed_generation") != generation:
            st.session_state.confirm_setup = False
            st.session_state.confirmed_generation = generation
        st.write("**Setup status: " + setup.get("status", "Unavailable") + "**")
        if setup.get("status") == "Ready":
            st.success("Treasury ready. Next: open M1 and M2 for Secure Channel and Login.")
        if setup.get("error"):
            st.error(setup["error"])
        if setup.get("notice"):
            st.warning(setup["notice"])
        confirmed = st.checkbox("I confirm switching all five workspaces to a fresh treasury", key="confirm_setup")
        if st.button("Initialize fresh treasury", type="primary", disabled=not confirmed or not state["fresh"] or state.get("replacing", False) or (root / "control/setup-request.json").exists() or read_status(attack_root)["active"]):
            try:
                request_setup(root, state["generation"], confirmed)
                st.info("Initialization requested. Watch the actual program progress below.")
            except (OSError, ValueError, KeyError) as exc:
                st.error(str(exc))
        if setup.get("events"):
            st.dataframe(setup["events"], hide_index=True)
        workspace_links(("M1", "M2"))
        with st.expander("Actual setup log"):
            path = root / "logs" / "setup.log"
            if path.exists():
                st.code(LogTail().read(path), language="text")
            else:
                st.caption("No setup log available.")
    setup_controls()


@st.fragment(run_every=3)
def milestone_status(kind):
    reports = progress_reports(root)
    st.subheader("Observed now")
    if not reports:
        st.info("No member observation yet. Open the member tabs to authenticate and refresh.")
        return
    if kind == "M1":
        st.dataframe([{"Member": r["member"], "Observed authentication": r["login"] + " Schnorr", "Report": "Stale - refresh member tab" if r["stale"] else "Recent"} for r in reports], hide_index=True)
        st.caption("Reported by independently authenticated member processes. Use Network Traffic for measured transport and replay checks.")
        return
    newest = max(reports, key=lambda r: r["updated"])
    if newest["stale"]:
        st.warning("This observation is stale. Open a member tab to refresh it.")
    operations = [o for o in newest["operations"] if o["kind"] == ("vault" if kind == "M2" else "vote")]
    if not operations:
        st.info("No opening requested yet." if kind == "M2" else "No vote created yet.")
        return
    for op in operations[-3:][::-1]:
        st.code(op["id"], language="text")
        st.write(f"{op['state'].capitalize()} / {op['contribution_count']} of 3 accepted contributions")
        st.caption("Accepted contributors: " + (", ".join(op.get("contributors", [])) or "None yet"))
        if kind == "M3":
            st.write(f"Encrypted ballots: {op['ballot_count']} / 5")
        if op["state"] == "opened":
            st.success("Vault recovered. Next: retrieve and download the file in a member tab.")
        elif op["state"] == "finalized":
            st.success(f"Aggregate yes count: {op['total']}; approved: {op['approved']}")
        elif op["state"] == "collecting":
            st.info(f"Next: {max(0, 3-op['contribution_count'])} more members contribute to this operation.")
        elif op["state"] == "voting":
            st.info("Next: remaining members submit their encrypted ballots.")


def threshold_demo():
    with st.expander("Examiner challenge: a different threshold"):
        st.write("This separate CLI demonstration preserves the five browser workspaces.")
        with st.form("threshold_form"):
            n = st.number_input("Members n", min_value=1, max_value=8, value=4, step=1, key="threshold_n")
            t = st.number_input("Threshold t", min_value=1, max_value=8, value=2, step=1, key="threshold_t")
            confirmed = st.checkbox("Confirm a fresh isolated threshold demonstration")
            requested = st.form_submit_button("Run threshold demonstration")
        if requested:
            try:
                submit(attack_root, "threshold", n=int(n), t=int(t), confirmed=confirmed)
                st.info(f"Requested {t}-of-{n}. Results below describe the executed parameters.")
            except (OSError, ValueError) as exc:
                st.error(str(exc))
        @st.fragment(run_every=2)
        def status():
            record = read_status(attack_root)["runs"].get("threshold", {}).get("secure", {})
            st.write("Threshold execution: " + record.get("status", "Not executed"))
            if record.get("error"):
                st.error(record["error"])
            if record.get("result"):
                r = record["result"]
                st.success(f"Verified recovery with {r['t']} of {r['n']} members.")
                st.json(r, expanded=False)
            if record.get("id"):
                downloads(record, "threshold_")
        status()


def evidence(historical_only=False):
    source = st.radio("Evidence source", ["Current session", "Historical evidence"], horizontal=True)
    if source == "Current session":
        records = [r for modes in read_status(attack_root)["runs"].values() for r in modes.values() if r.get("id")]
        if not records:
            st.info("No current runs. Start a comparison in Live Attacks or Network Traffic.")
            return
        selected = st.selectbox("Current execution", range(len(records)), format_func=lambda i: records[i]["id"])
        r = records[selected]
        st.write(r["status"])
        downloads(r, "evidence_")
        with st.expander("Measured result and capture inspection"):
            st.json({k: r[k] for k in ("result", "capture", "started", "finished") if k in r})
    else:
        st.info("Historical integration evidence. These files are not results from the current live laboratory.")
        scenario = st.selectbox("Recorded scenario", ["secure", "plain", "A1", "A5", "A7", "A3", "replay"])
        folder = BASE / "captures" / "integrated" / scenario
        try:
            st.json(json.loads((folder / "result.json").read_text("utf-8")), expanded=False)
            for capture in folder.glob("*.pcapng"):
                st.download_button("Download historical capture", capture.read_bytes(), file_name=capture.name)
            with st.expander("Historical logs and capture inspection"):
                st.code(LogTail().read(folder / "logs" / "server.log"), language="text")
                if (folder / "validation.json").exists():
                    st.json(json.loads((folder / "validation.json").read_text("utf-8")))
        except (OSError, ValueError):
            st.warning("Historical evidence unavailable.")


if page == "Home":
    st.title("Evaluate the treasury in 15 minutes")
    state = supervisor(root)
    st.write("Treasury running" if state["fresh"] and state.get("server_running") else "Supervisor unavailable - start start_demo.cmd")
    st.markdown("1. **Founder Setup / 2 min:** initialize fresh identities and vault.\n2. **M1 / 2 min:** authenticate M1 and M2.\n3. **M2 / 3 min:** open the vault with three contributions.\n4. **M3 / 3 min:** collect ballots and reveal the aggregate.\n5. **Live Attacks / 5 min:** compare A1 and A5, then show matching evidence.")
    st.button("Start with Founder Setup", type="primary", on_click=go, args=("Founder Setup",))
    st.caption("Each page tells you what to do next. Keep member tabs open during the evaluation.")
elif page == "Founder Setup":
    founder_setup()
elif page == "Member Workspaces":
    st.title("Member Workspaces")
    st.write("Open each owner in a separate tab. Use the same operation ID when contributing or voting.")
    workspaces()
elif page[:2] in MILESTONES:
    kind = page[:2]
    spec = MILESTONES[kind]
    st.title(page)
    st.write(spec["purpose"])
    milestone_status(kind)
    st.subheader("Demonstrate it")
    st.markdown("\n".join(f"{i}. {step}" for i, step in enumerate(spec["steps"], 1)))
    workspace_links(("M1", "M2") if kind == "M1" else ("M1", "M3", "M5") if kind == "M2" else ("M1", "M2", "M3", "M4", "M5"))
    st.caption("Expected: " + spec["expected"])
    with st.expander("Technical details and verification code"):
        st.write(spec["technical"])
        st.code(spec["source"], language="text")
    if kind == "M2":
        threshold_demo()
elif page == "Live Attacks":
    st.title("Live Attacks")
    scenario = st.selectbox("Scenario", ["A1", "A5", "A7", "A3"], format_func=lambda k: k + " / " + SCENARIOS[k]["name"], key="attack_scenario")
    with st.container(border=True, key="attack_surface"):
        attack_panel(scenario)
elif page == "Network Traffic":
    st.title("Network Traffic")
    st.write("Capture actual localhost traffic, then inspect the matching execution.")
    task = st.selectbox("Traffic task", ["Capture and inspect", "Compare plaintext and encryption", "Test replay rejection"])
    if task == "Capture and inspect":
        evidence()
        with st.expander("Wireshark: how to capture and inspect"):
            st.write("In Live Attacks, expand Run options and enable capture before starting. Open the downloaded pcapng in Wireshark and choose Follow TCP Stream.")
            st.code("tcp.port == 15050 || tcp.port == 16000", language="text")
            st.write("These are isolated laboratory ports. Original CLI captures use 5050/6000; stop the normal treasury before using those ports.")
            st.code("tcp.port == 5050 || tcp.port == 6000", language="text")
    else:
        attack_panel("transport" if task == "Compare plaintext and encryption" else "replay")
else:
    st.title("Evidence")
    evidence()
