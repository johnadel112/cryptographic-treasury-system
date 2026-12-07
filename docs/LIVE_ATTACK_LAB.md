# Live attacks and real evidence

Choose Live Attacks, then A1, A5, A7 or A3. One primary **Run Both and Compare** button starts the existing isolated CLI runner. Side-by-side panels show actual status and a short measured outcome. Nothing is marked observed before execution.

Expand **Run options** to enable real loopback capture or pause display refresh. **Technical verification** contains the existing diagrams, proof equations, public operands, source references and A3 statistics. **Actual logs, timeline and downloads** contains role tabs and exports. **Additional controls** retains individual weak/secure runs and reset. Stop is visible while a run is active.

Network Traffic retains plaintext/encryption and replay comparisons. Evidence separates current-session runs from historical integration evidence. Downloads contain real files only; unavailable or unverified captures remain labeled.

## Evaluation flow

Use **Member Workspaces** to open M1-M5. The three **Project Milestones** pages provide numbered steps and actual operation identifiers. Member tabs publish public observations after authenticated overview requests. The hub never logs in or reads private owner files; reports older than 20 seconds are marked stale.

1. M1 logs in interactively; M2 selects non-interactive Schnorr. Show their signed requests in Activity.
2. M1 requests one vault opening. M1 and M3 contribute to that same ID: two remain insufficient. M5 contributes third; retrieve and download the file from a member workspace.
3. Create one spending vote. Each of the five members submits its own encrypted ballot for that ID. Three members then contribute verified partial decryptions. Show only the aggregate.
4. Run A1 and A5 in the laboratory, then the selected bonus A7 or A3. Explain the disabled control before running and compare actual logs afterward.

## Supported scenarios

| Scenario | Classification | Weak run | Secure comparison |
|---|---|---|---|
| A1 | Mandatory, milestone 1 | Unsigned handshake permits Mallory to read login traffic. Altering the signed spending request is rejected. | Member rejects Mallory's substituted handshake signature. |
| A5 | Mandatory, milestone 2 | Proof checking is disabled. M3 changes its partial decryption; recovery fails. | M3's proof fails; M4 substitutes and the original file is recovered. |
| A7 | Optional bonus, milestone 3 | Unsigned ballot modification produces aggregate 3. | Ballot signature rejects the change; legitimate resubmission produces aggregate 2. |
| A3 | Optional bonus, milestone 1 | Guess a 4-bit challenge, up to 256 attempts; report actual attempts. | Eight guesses against fresh 128-bit challenges are rejected. |
| Replay | Required channel check | Unavailable: the existing implementation has no weak replay runner. | Duplicating an encrypted frame fails the receive-counter check. |
| Transport | Required capture comparison | Both logins and signed requests run with `no-encryption`. | Both run using AES-GCM transport. Matching captures verify wire visibility when available. |

**A7 deliberately uses the same unsigned-handshake carrier in both modes to isolate ballot signatures.** Its secure panel refers to ballot integrity, not a fully authenticated channel. A1 separately demonstrates authenticated channel rejection. A3 is probabilistic: failed weak attempts or unexpected secure acceptance are failures to verify the expected demonstration, never fabricated successes. Eight secure trials are not a security proof. The A3 attacker has M3's signing identity but does not read M3's independent login secret.

## Controls and observations

- **Run weak**, **Run secure**, or **Run Both and Compare** submits a fixed approved request to the supervisor. Both creates two fresh runtimes; no identities or results are reused between modes.
- **Stop** requests cancellation, including during setup or a member call. The controller terminates and waits for its owned processes. The second mode is cancelled if it has not started.
- **Reset laboratory** is available after cleanup. It clears the current result view, preserving evidence on disk and all normal treasury data. A supervisor restart also starts a new view; prior run folders remain available locally.
- A running job has a 240-second deadline per mode, a 20 MB process-output ceiling, and bounded log/timeline views. Another browser tab or Streamlit rerun cannot launch a duplicate job. A cross-process lease reserves the laboratory port pair during setup and execution.
- **Not executed** means there is no observation. **Verified** means the real runner's checks and parsed result contract passed. A verified weak panel labels the measured weak-mode result; green indicates the expected protection. **Failed**, **Timed out**, and **Cancelled** are explicitly unverified.
- Select an execution to inspect all participating role tabs. Severity and text filters apply to the last 160 matching lines per tab. The inspector reads only fixed public log paths, with a 20 MB per-file ceiling; it never reads owner directories. Raw log downloads preserve the actual bytes. Refresh can be paused. The timeline lists actual process starts/exits, returned member actions, checked results and cleanup, and supports event filtering. It does not mark authentication complete merely because a process started.
- **Prepare evidence export**, then **Download measured evidence**, downloads a ZIP containing only fixed evidence paths: measured results, metadata/source hashes, public events, role logs and an actual capture if produced. Private runtime files, CLI stdout/proof payloads and recovered files are excluded. A capture can be explicitly unverified even when the cryptographic test passes.

## Isolation and original programs

Normal treasury data remains under `runtime/lab/data`. Laboratory runs are under `runtime/lab/attack-lab/runs/<scenario>-<mode>-<random-id>/`, with their own `data` and `logs` folders. Each identity is initialized in its own owner CLI process. `treasury.demo.Demo` provides the existing orchestration and attack mathematics; `ObservedDemo` adds cancellable lifecycle tracking and public events. No secure protocol checks were weakened for the UI.

The attack server listens only on **127.0.0.1:15050**, Mallory only on **127.0.0.1:16000**. Neither endpoint is editable in the hub. Occupied or overlapping ports produce an error; the controller does not terminate their occupants. The request interface allows only the predefined scenario/mode/action fields, with no command, target, executable or payload input. All subprocesses use argument lists, never shell interpolation. Closing the supervisor cleanly cancels active attacks before terminating its normal workspace processes.

The original CLI defaults remain **5050/6000**, and combined scenario outputs remain compatible:

```powershell
.venv-dashboard\Scripts\python.exe -m treasury.demo A1
.venv-dashboard\Scripts\python.exe -m treasury.demo A5
.venv-dashboard\Scripts\python.exe -m treasury.demo A7
.venv-dashboard\Scripts\python.exe -m treasury.demo A3
.venv-dashboard\Scripts\python.exe -m treasury.demo replay
.venv-dashboard\Scripts\python.exe -m treasury.demo plain
.venv-dashboard\Scripts\python.exe -m treasury.demo secure
```

To run an individual comparison beside the normal treasury, first ensure the hub laboratory is idle:

```powershell
.venv-dashboard\Scripts\python.exe -m treasury.demo A5 --mode secure --server-port 15050 --mallory-port 16000
```

CLI port overrides change only local listening ports; Mallory has no configurable remote host. Default CLI commands require 5050/6000 free. Parameterized vault demonstrations remain available, e.g. `python -m treasury.demo vault --n 4 --t 2` and `--n 5 --t 4`.

## Packet captures

The supervisor detects installed `tshark`, its `dumpcap` capture component, and an accessible loopback interface. Capture uses a directly owned dumpcap process, so no capture grandchild is left behind when stopping. Enable **Capture loopback traffic with detected tshark** before running. Capture is capped at 245 seconds / 10 MB and is associated with that exact mode's result, role logs and source hashes. Capture parsing reuses `scripts/run_captures.inspect_capture` with the isolated display filter.

Live capture filter: `tcp port 15050 or tcp port 16000`.

Wireshark display filter: `tcp.port == 15050 || tcp.port == 16000`.

If capture is unavailable or fails, the cryptographic run continues and the UI says why capture is unverified/unavailable. No synthetic packet data is created. Install Wireshark with Npcap loopback support on Windows; restart the supervisor to redetect it. For manual capture, select the loopback adapter, set the capture filter above, start capture **before** Run, stop after both modes finish, and save it separately with those runs' exports. Use Follow TCP Stream to inspect the handshake and subsequent frames.

### Formal assignment evidence on 5050/6000

The official handouts require those ports. Preserve that procedure independently of the isolated dashboard:

1. Finish/stop laboratory work, then run `start_demo.cmd --stop` for the normal runtime. Existing keys, ledger, votes and vault remain on disk. Stop any separately launched CLI demo yourself; never kill an unknown port occupant.
2. Run `.venv-dashboard\Scripts\python.exe scripts/run_captures.py --scenario secure --interface 10`, replacing `10` with your actual loopback adapter from `tshark -D`. This original capture tool creates fresh identities and keeps matching logs with the capture.
3. Repeat for `plain`, `A1`, `replay`, and `A3` if selected. Use new output directories. The original display filter is `tcp.port == 5050 || tcp.port == 6000`. A4 is not implemented; do not claim its optional capture exists.
4. Demonstrate A5 and A7 using their matching logs. Restart `start_demo.cmd` to resume the normal treasury.

**Recorded Evidence** remains a separate historical page reading `captures/integrated`; it never populates the live result panels.

## Verification and limitations

Run the complete suite in the dashboard environment:

```powershell
.venv-dashboard\Scripts\python.exe -m pytest -v
.venv-dashboard\Scripts\python.exe scripts/verify_lab_browser.py --attack-lab
```

The optional browser check needs Playwright and an installed Chromium/Edge browser (`pip install playwright` in this environment). It drives all five workspaces, the shared vault and vote, live attack controls, evidence download, cancellation/reset, and checks that laboratory execution leaves the normal data files byte-for-byte unchanged after member polling tabs close. Core subprocess tests now use temporary loopback ports, allowing the normal treasury to remain running.

This remains a trusted single-laptop educational application, not a remotely hosted multiuser service. Owner separation is enforced by code paths and independently running programs; all processes run as the same OS user, not separate operating-system sandboxes. Keep the launcher terminal open and use Ctrl+C or `--stop` for cleanup; force-killing the supervisor or powering off bypasses graceful cleanup. Do not submit secrets as a spending reason or arbitrary source-code edits to the fixed scenario programs. Existing founder trust, threshold-collusion and missing ballot bit-validity-proof limitations still apply.

Manual evaluation tasks remain: rehearse the timing, show a fresh setup and alternate threshold inputs, inspect formal Wireshark captures, record each attack within the assignment time limit, and ensure every student can explain all code and cryptography. The UI does not replace those requirements or manufacture a screen recording.

## Dedicated observation views

A1 draws the configured M1 ? Mallory ? treasury route, annotating only TCP connections and point substitutions observed in Mallory's log. The transcript panel shows abbreviated X/Y and signature decisions. Login exposure, signed-request rejection and secure handshake rejection are independent indicators. The diagram summarizes a run; it is not a packet animation or per-connection trace.

A5 draws the members that actually returned contribution responses and the observed vault state. `PUBLIC_PROOF` records are emitted at the existing verifier: both equality checks, abbreviated public operands and their decision. The skipped weak check does not claim either equality was evaluated. Malformed inputs rejected before the equations have no equation observation. No raw share or secret is included. Eight hex digits are explanatory labels, insufficient to recompute a proof independently. M4 is labeled a replacement only in A5.

A7 displays actual encrypted ballot counts, returned signature failures, and a chart populated only by verified aggregate results. The warning about the unsigned-handshake carrier in **both modes** remains visible. Neither model nor chart infers individual plaintext votes.

A3 counts completed attempt records from the owning M3 process. Challenge sizes are labeled **configured**, rather than inferred from truncated challenges. Archived run statistics include cancelled/failed runs with their statuses, inspect the most recent 100 runs and never manufacture success. A failed weak run can exhaust its budget; a few secure rejections do not prove security.

## Fresh threshold setup

M2 / Examiner challenge requires explicit confirmation before submitting a `threshold` request. Integers must satisfy `1 <= t <= n <= 8`; booleans, remote targets and additional request fields are rejected. A new `threshold-secure-<random>` directory uses the same process/port lease, cancellation and deadline as attacks. It calls the original `Demo.setup()` and `Demo.vault()`. Each member authenticates using its own owner CLI and files. The controller sees public responses, and compares the demonstration input and recovered output bytes; it never reads private owner files.

Use 2-of-4 and 4-of-5 during examiner questions. Observe collecting states before the last contribution, then opened and verified recovery. The default 3-of-5 checks both original quorums. At t=1 there is no preceding contribution state to display. The normal five-member workspace is preserved. To reset that normal workspace for the full assessment, stop its supervisor and launch `start_demo.cmd --run-dir runtime/evaluation-new` with a new directory as documented above; this UI does not delete existing keys or evidence.

The interface shows the last 250 lifecycle events and bounded log views. Packet downloads are actual captured files, including explicitly unverified captures when indicated; a download alone does not certify a capture. The original mathematical verifier and CLI behavior are preserved; the added proof audit observes its existing public operands and decisions.
