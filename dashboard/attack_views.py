"""Measured presentation models. No owner files, client calls or synthetic events."""
import json
import re
from pathlib import Path

from dashboard.laboratory import events, run_root
from treasury.attack_catalog import ROLES


def raw_log(root, run_id, role):
    if role not in ROLES:
        raise ValueError("Unknown role")
    folder = run_root(root, run_id)
    path = folder / "logs" / (role + ".log")
    if path.is_symlink() or path.resolve().parent != (folder / "logs").resolve() or (folder / "logs").is_symlink():
        raise ValueError("Invalid log location")
    if not path.exists():
        return b""
    if path.stat().st_size > 20_000_000:
        raise ValueError("Log exceeds export limit")
    return path.read_bytes()


def severity(line):
    if any(word in line.lower() for word in ("failed", "rejected", "rejection", "error")):
        return "Rejection"
    if any(word in line.lower() for word in ("warning", "weak", "skipped")):
        return "Warning"
    return "Information"


def observations(root, record):
    model = dict(actions=[], proofs=[], attempts=[], transcript=[], ciphertexts=[], logs={}, unavailable=[])
    if not record.get("id"):
        return model
    try:
        model["events"] = events(root, record["id"])
    except (OSError, ValueError):
        model["events"] = []
        model["unavailable"].append("Timeline observations unavailable")
    model["actions"] = [v for v in model["events"] if v.get("stage") == "Member action returned"]
    for role in ROLES:
        try:
            text = raw_log(root, record["id"], role).decode("utf-8", errors="replace")
        except (OSError, ValueError):
            model["unavailable"].append(role + " log unavailable or exceeds the read limit")
            text = ""
        model["logs"][role] = text
        for line in text.splitlines():
            if role == "mallory" and "A1 PLAINTEXT member->server: " in line:
                try:
                    message = json.loads(line.split("A1 PLAINTEXT member->server: ", 1)[1])
                    if message.get("type") == "ballot":
                        model["ciphertexts"].append({k: str(message[k])[:8] for k in ("c1", "c2") if k in message})
                except (ValueError, AttributeError):
                    pass
            if "PUBLIC_PROOF " in line and role == "server":
                try:
                    proof = json.loads(line.split("PUBLIC_PROOF ", 1)[1])
                    allowed = {"operation", "member_index", "decision", "equation_1", "equation_2", "g", "c1", "h_i", "d_i", "T1", "T2", "e", "z"}
                    model["proofs"].append({k: v for k, v in proof.items() if k in allowed})
                except (ValueError, AttributeError):
                    pass
            if role == "M3":
                match = re.search(r"A3 attempt=(\d+) guessed=(\d+) accepted=(True|False)", line)
                if match:
                    model["attempts"].append(dict(attempt=int(match[1]), accepted=match[3] == "True"))
            if any(token in line for token in ("handshake sent", "hs-server signature", "hs-member signature", "channel ready", "session established", "handshake signatures omitted", "changed signed request", "signature or sequence verification FAILED", "ballot signature", "ballot accepted", "changed c2", "replaced member X", "replaced server Y", "two local TCP", "PUBLIC_PROOF", "g^z=R*X^e")):
                model["transcript"].append(dict(role=role, observation=line))
    return model


def attempt_history(root):
    rows = []
    for path in sorted((Path(root) / "runs").glob("A3-*/metadata.json"), key=lambda p: p.stat().st_mtime, reverse=True)[:100]:
        if path.is_symlink():
            continue
        try:
            record = json.loads(path.read_text("utf-8"))
            measured = observations(root, record)["attempts"]
            rows.append(dict(run=record["id"], mode=record["mode"], status=record["status"],
                attempts=len(measured), authenticated=any(a["accepted"] for a in measured) if measured else None,
                seconds=record.get("elapsed")))
        except (OSError, ValueError, KeyError):
            continue
    return rows


def graph(st, nodes, edges):
    dot = ['digraph { rankdir=LR; bgcolor="transparent"; node [shape=box style="rounded,filled" fillcolor="#10243a" color="#22d3ee" fontcolor="#e2e8f0"]; edge [color="#0891b2" fontcolor="#64748b"];']
    for key, label in nodes.items():
        dot.append(f'{json.dumps(key)} [label={json.dumps(label)}];')
    for a, b, label in edges:
        dot.append(f'{json.dumps(a)} -> {json.dumps(b)} [label={json.dumps(label)}];')
    st.graphviz_chart("\n".join(dot) + "}")


def render(st, scenario, mode, record, model):
    for notice in model["unavailable"]:
        st.warning(notice)
    result = record.get("result", {}) if record.get("status") == "Verified" else {}
    actions = model["actions"]
    logs = model["logs"]
    if scenario == "A1":
        st.markdown("**Handshake / confidentiality / request integrity**")
        m1 = logs.get("M1", "")
        mallory = logs.get("mallory", "")
        server = logs.get("server", "")
        incoming = "TCP connection observed" if "two local TCP connections" in mallory else "Unavailable"
        outgoing = "X substitution observed" if "replaced member X" in mallory else "Unavailable"
        graph(st, {"M1": "M1", "Mallory": "Mallory :16000", "server": "Treasury :15050"}, [("M1", "Mallory", incoming), ("Mallory", "server", outgoing)])
        st.caption("Configured proxy route. Edge labels report Mallory's observed connections and substitutions. Use packet capture to correlate individual TCP streams.")
        st.write("Confidentiality: " + ("login transcript exposed" if "login_interactive_finish" in mallory else "exposure not observed"))
        st.write("Signed request: " + ("tampering rejected" if "request signature or sequence verification FAILED" in server else "decision unavailable"))
        st.write("Server handshake signature: " + ("rejected by M1" if "hs-server signature verification FAILED" in m1 else "omitted in observed weak handshake" if "handshake signatures omitted" in m1 else "decision unavailable"))
    elif scenario in ("A5", "threshold"):
        st.markdown("**Vault contribution verification**")
        setup = next((e for e in model.get("events", []) if e.get("stage") == "Identity setup completed"), {})
        threshold = setup.get("threshold")
        contributions = [a for a in actions if a.get("action") == "contribute"]
        count = next((a["result"]["contribution_count"] for a in reversed(contributions) if "contribution_count" in a.get("result", {})), None)
        st.metric("Accepted contributions", "Unavailable" if count is None else f"{count} / {threshold}")
        if count is not None and threshold:
            st.progress(min(count / threshold, 1.0))
        nodes = {"vault": "Vault: " + next((a["result"]["state"] for a in reversed(actions) if "state" in a.get("result", {})), "not observed")}
        edges = []
        for a in contributions:
            name = a["member"]
            nodes[name] = name + (" / replacement" if scenario == "A5" and name == "M4" else "")
            edges.append((name, "vault", "accepted" if a.get("accepted") else "rejected"))
        graph(st, nodes, edges)
        if contributions:
            st.dataframe([dict(member=a["member"], accepted=a["accepted"], operation=a.get("result", {}).get("id", "Unavailable"), decision=a.get("error") or a.get("result", {}).get("state", "Unavailable")) for a in contributions], hide_index=True)
        with st.expander("Chaum-Pedersen verification / public operands"):
            st.latex(r"g^z \equiv T_1 h_i^e\pmod p,\qquad c_1^z \equiv T_2 d_i^e\pmod p")
            st.code('e = H("dec", i, c1, h_i, d_i, T1, T2)', language="text")
            st.caption("Eight leading hex digits from the server's actual verification. These abbreviations cannot independently reproduce the equations. SKIPPED means neither equation was checked.")
            if model["proofs"]:
                st.dataframe(model["proofs"], hide_index=True)
            else:
                st.info("Public proof observations unavailable; run with the updated supervisor.")
    elif scenario == "A7":
        st.markdown("**Encrypted ballots → verified aggregate**")
        ballots = [a for a in actions if a.get("action") == "ballot"]
        count = next((a["result"]["ballot_count"] for a in reversed(actions) if "ballot_count" in a.get("result", {})), None)
        st.metric("Encrypted ballots collected", "Unavailable" if count is None else f"{count} / 5")
        rejected = any(not a.get("accepted") and "ballot signature" in a.get("error", "") for a in ballots)
        graph(st, {"members": "Independent members", "proxy": "Mallory", "aggregate": "Encrypted aggregate", "tally": "Final aggregate"}, [("members", "proxy", "ballot actions: " + str(len(ballots))), ("proxy", "aggregate", "signature rejected alteration" if rejected else "rejection not observed"), ("aggregate", "tally", "total " + str(result.get("weak_total", result.get("signed_total", "unavailable"))))])
        if ballots:
            st.dataframe([dict(member=a["member"], accepted=a["accepted"], verification=a.get("error") or "Encrypted ballot accepted") for a in ballots], hide_index=True)
        if model["ciphertexts"]:
            st.caption("Public ciphertext seen by Mallory before alteration (leading hex digits)")
            st.dataframe(model["ciphertexts"], hide_index=True)
        st.caption("No individual plaintext ballots are read or displayed.")
    elif scenario == "A3":
        st.markdown("**Schnorr challenge guessing**")
        st.metric("Configured challenge size", "4 bits" if mode == "weak" else "128 bits")
        attempts = model["attempts"]
        st.metric("Observed completed attempts", len(attempts) if attempts else "Unavailable")
        accepted = any(a["accepted"] for a in attempts)
        st.write("Authentication: " + ("accepted" if accepted else "no acceptance observed" if attempts else "not observed"))
        graph(st, {"attacker": "M3 attack process", "challenge": "Fresh server challenge", "result": "Accepted" if accepted else "No acceptance observed"}, [("attacker", "challenge", "R = g^z X^(-e')"), ("challenge", "result", str(len(attempts)) + " completed guesses")])
        if attempts:
            st.dataframe(attempts, hide_index=True, height=180)
        st.caption("A finite failed run does not prove security. Weak runs can also exhaust their attempt budget without success.")
    if model["transcript"]:
        with st.expander("Observed public transcript and verification decisions"):
            st.dataframe(model["transcript"][-80:], hide_index=True)


def terminals(st, root, run_id, model):
    st.subheader("Live terminal inspector")
    severity_filter = st.selectbox("Event severity", ["All", "Rejection", "Warning", "Information"], key="severity_" + run_id)
    query = st.text_input("Filter log text", key="query_" + run_id).lower()
    roles = [r for r in ROLES if r in ("server", "mallory", "founder", "controller") or model["logs"].get(r)]
    for tab, role in zip(st.tabs(roles), roles):
        with tab:
            lines = model["logs"].get(role, "").splitlines()
            selected = [line for line in lines if query in line.lower() and (severity_filter == "All" or severity(line) == severity_filter)][-160:]
            for line in selected[-3:]:
                level = severity(line)
                if level == "Rejection":
                    st.error(line[:500])
                elif level == "Warning":
                    st.warning(line[:500])
            st.code("\n".join(selected) or "No matching observed log lines.", language="text")
            if lines:
                st.download_button("Download " + role + " raw log", raw_log(root, run_id, role), file_name=run_id + "-" + role + ".log", key="raw_" + run_id + role)


def comparison(st, scenario, runs, root):
    if scenario == "A7":
        values = {}
        for mode, key in (("weak", "weak_total"), ("secure", "signed_total")):
            record = runs.get(mode, {})
            if record.get("status") == "Verified" and key in record.get("result", {}):
                values["Unsigned" if mode == "weak" else "Signed"] = record["result"][key]
        if values:
            st.subheader("Measured aggregate yes totals")
            st.bar_chart({"Aggregate yes": values}, color="#0891b2")
    if scenario == "A3":
        history = attempt_history(root)
        st.subheader("Repeated-run observations")
        if history:
            st.dataframe(history, hide_index=True)
            for mode in ("weak", "secure"):
                rows = [r for r in history if r["mode"] == mode and r["attempts"]]
                if rows:
                    st.caption(f"{mode}: {len(rows)} runs with attempts; {sum(r['authenticated'] is True for r in rows)} observed successes; mean completed attempts {sum(r['attempts'] for r in rows)/len(rows):.1f}. Includes interrupted runs as labeled; latest 100 archived runs only.")
        else:
            st.info("No archived A3 runs yet.")
