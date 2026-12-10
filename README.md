# Cryptographic Treasury System

## Start the five-member dashboard on Windows

From the downloaded workspace folder or this repository folder, run:

```powershell
.\start_demo.cmd
```

Open the central dashboard at http://127.0.0.1:8500 and use its M1–M5 cards. Member workspaces run independently on ports 8501–8505 and connect to the same authenticated TCP server on port 5050. The older `python -m treasury.dashboard` command starts only one member (M1 by default); use the startup script for the full demonstration. Keep the launcher terminal open.

For the shared vault and private vote walkthrough, see [the 15-minute demonstration guide](docs/MULTI_MEMBER_DEMO.md).

## Evaluation interface

Open the hub at http://127.0.0.1:8500. **Home** gives the 15-minute route; every page shows the next action.

- **System:** Home, Founder Setup, Member Workspaces.
- **Project Milestones:** M1 - Secure Channel and Login, M2 - Threshold Vault, M3 - Private Voting.
- **Security Testing:** Live Attacks, Network Traffic, Evidence.

**Founder Setup** runs the real identity and founder CLIs after confirmation, preserves the previous runtime, and restarts the five fixed-owner member processes against the new treasury. Reload existing member tabs afterward. The supervisor remembers the active runtime on restart. This control is fixed to the normal 3-of-5 treasury; an isolated configurable threshold form is available under M2.

**Live Attacks** has one primary Run Both and Compare action for A1, A5, A7 and A3. Actual weak/secure results appear first. Expected outcomes, diagrams, equations, role logs, source references and downloads are collapsed. Network Traffic retains real transport/replay comparisons and capture inspection. Current-session evidence is labeled separately from historical evidence.

See [the evaluation guide](docs/MULTI_MEMBER_DEMO.md) and [the laboratory guide](docs/LIVE_ATTACK_LAB.md) for details. All original CLI commands below remain supported.

German International University, ICS505 Cryptography. Deadline: 12 December 2026.
GROUP: `16002216-16003727-16004417-16005162`.

Yassin Ahmed (16002216): homomorphic voting. Divan Bishoy (16003727): Shamir/Feldman and threshold vault. John Adel (16004417): identities, certificates, secure channel, integration. Mohamed Essam (16005162): Schnorr login and signed requests. Original commits remain in Git history.

The three milestones run in one Python `treasury` package using independent owner processes and framed TCP on localhost. Secure mode is the default. The central Streamlit hub and owner-local dashboards are included; the underlying roles still use secure TCP.

```mermaid
flowchart LR
 F[Founder: public certificates and signed vault setup] --> S[Treasury server :5050]
 F --> M[Independent M1..Mn: own key, login secret and share]
 M <-->|Signed ECDH, AES-GCM, Schnorr, signed operations| S
 M -. controlled local demo .-> A[Mallory :6000]
 A -.-> S
```

Python 3.10/3.12, cryptography, pytest; optional Wireshark/Npcap and ReportLab. Shared parameters are RFC 3526 Group 14, q=(p-1)/2, g=4, default t=3/n=5. Protocols: P-256 ECDSA/ECDH, HKDF-SHA256, AES-256-GCM, Schnorr, Shamir/Feldman, ElGamal and Chaum-Pedersen proofs.

## Install and test

From the repository root, Windows PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements-dev.txt
python -m pytest -v
```

Linux/macOS:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-dev.txt
python -m pytest -v
```

Run demos sequentially: ports 5050 and 6000 must be free. Every demo creates a new ignored runtime directory, starts real CLI subprocesses, checks results and stops its own processes. It never deletes prior runs or loads member private files in the controller.

```sh
python -m treasury.demo secure
python -m treasury.demo vault
python -m treasury.demo vault --n 4 --t 2
python -m treasury.demo vault --n 5 --t 4
python -m treasury.demo vote --votes 1,1,1,1,1
python -m treasury.demo vote --votes 0,0,0,0,0
python -m treasury.demo vote --votes 1,0,1,0,1
python -m treasury.demo vote --votes 1,0,1,0,0
```

`vault` verifies M1/M3/M5 and M2/M4/M5 recover identical input bytes; before the third share the operation remains collecting. Changing n/t creates a fresh setup. Voting always requires at least three yes votes, independently of t.

## One-command five-member demonstration (Windows)

From the repository folder, run:

```powershell
.\start_demo.cmd
```

The script creates/uses `.venv-dashboard`, installs the dashboard dependencies, initializes a fresh 3-of-5 runtime on first use through separate owner/founder CLIs, and starts **all seven processes**. It opens the central dashboard at **http://127.0.0.1:8500**. Five member cards open M1-M5 on ports 8501-8505; all connect to the same treasury TCP server on 5050. Keep the launch terminal open; Ctrl+C stops its child processes. Existing runtime state is preserved on restart.

In the hub, open M1, M3 and M5. M1 requests **one** vault opening; all three select that same operation ID and independently contribute. Every workspace refreshes its authenticated progress every five seconds and displays accepted contributor names. Two contributions stay collecting; the third enables file retrieval. For voting, use all five member tabs to cast private ballots, then any three valid members decrypt the aggregate. The hub can relaunch a stopped member without restarting the others or reading anyone's credentials.

For a clean evaluation use `.\start_demo.cmd --run-dir runtime/lab-new`. If ports are already occupied, stop the earlier demo or select an alternate block: `.\start_demo.cmd --server-port 6050 --hub-port 8600 --member-base-port 8601`. No unrelated process is terminated automatically. Two launchers cannot own the same runtime. See [demonstration guide](docs/MULTI_MEMBER_DEMO.md).

Linux/macOS (after installing requirements-dashboard.txt in an environment): `python -m treasury.lab`.

## Streamlit member dashboard

After the fresh owner/founder setup below, start the treasury server in its own terminal. Install the dashboard in a separate environment (the optional PDF builder has different Pillow requirements):

```powershell
python -m venv .venv-dashboard
.\.venv-dashboard\Scripts\Activate.ps1
python -m pip install -r requirements-dashboard.txt
python -m treasury.dashboard --name M1 --data-dir runtime/live1 --port 8501
```

Linux/macOS activation: `. .venv-dashboard/bin/activate`. Open **http://127.0.0.1:8501**, choose a login method, then **Connect / refresh**. Use Overview, Vault, Voting, Activity and Evidence to inspect real state and perform authenticated actions. Progress refreshes automatically every five seconds; it can be paused in the sidebar. Each process has one fixed owner:

```sh
python -m treasury.dashboard --name M2 --data-dir runtime/live1 --port 8502
python -m treasury.dashboard --name M3 --data-dir runtime/live1 --port 8503
python -m treasury.dashboard --name M4 --data-dir runtime/live1 --port 8504
python -m treasury.dashboard --name M5 --data-dir runtime/live1 --port 8505
```

Run those in separate terminals if needed; all connect to the same treasury server on 5050. The dashboard loads only its owner's credentials/share, never server state or another member's private files. No identity selector, weak-mode toggle or automatic action retry is provided. This is a local owner application, not a shared hosted website. See [dashboard guide](docs/STREAMLIT_DASHBOARD.md).

## Manual independent processes

Use a NEW data directory each time (replace `runtime/live1` everywhere). Never reuse a setup with different parameters. Each owner initializes its own identity; founder reads published keys and is the sole setup exception allowed to distribute shares. These commands work in both shells:

```sh
python -m treasury.server --init-identity --data-dir runtime/live1
python -m treasury.member --name M1 --init-identity --data-dir runtime/live1
python -m treasury.member --name M2 --init-identity --data-dir runtime/live1
python -m treasury.member --name M3 --init-identity --data-dir runtime/live1
python -m treasury.member --name M4 --init-identity --data-dir runtime/live1
python -m treasury.member --name M5 --init-identity --data-dir runtime/live1
python -m treasury.founder --n 5 --t 3 --data-dir runtime/live1
python -m treasury.server --data-dir runtime/live1
```

The last command stays running in its terminal. Activate the same virtual environment in additional member terminals. Founder optionally accepts `--vault-file PATH` and `--expires YYYY-MM-DD` (certificate expiry, default `2026-12-31`; a past or malformed date is refused), for example `python -m treasury.founder --n 5 --t 3 --data-dir runtime/live1 --expires 2027-06-30`; `founder.log` then shows `issued certificate name=M1 ... expires=2027-06-30 sig=...`. Existing setup files cause refusal before replacement. A new directory is the safe fresh-start mechanism.

```sh
python -m treasury.member --name M1 --data-dir runtime/live1 --login interactive
python -m treasury.member --name M2 --data-dir runtime/live1 --login noninteractive
python -m treasury.member --name M1 --data-dir runtime/live1 --command request --op ping
python -m treasury.member --name M1 --data-dir runtime/live1 --command spend --amount 50 --reason pizza
python -m treasury.member --name M2 --data-dir runtime/live1 --command ledger
```

Each command creates a fresh secure connection and authenticates before the operation. A `probe` only tests transport and never authenticates. A spend starts a vote; it does not approve payment. Sequence numbers persist and rejected operations do not consume them.

### Vault

After setup, each member checks its share against the founder's commitments (`g^s_i = h_i`). A mismatch sends a signed complaint to the server and the member refuses to take part:

```sh
python -m treasury.member --name M4 --data-dir runtime/live1 --command check-share
```

```sh
python -m treasury.member --name M1 --data-dir runtime/live1 --command open-vault
```

Copy the returned `result.id` into OPERATION_ID below (this is a placeholder, not a literal identifier). Each member reads only its own share:

```sh
python -m treasury.member --name M1 --data-dir runtime/live1 --command contribute --operation OPERATION_ID
python -m treasury.member --name M3 --data-dir runtime/live1 --command contribute --operation OPERATION_ID
python -m treasury.member --name M5 --data-dir runtime/live1 --command contribute --operation OPERATION_ID --output runtime/recovered.txt
```

Two contributions remain `collecting`; the third opens the file. Create another opening ID and use M2/M4/M5 to compare outputs. No process reconstructs the treasury scalar during opening. The server verifies founder-signed commitments and derives verification keys; it never reads member share files.

### Private vote

The first spend on a fresh setup returns vote number 1 and operation ID `vote-1` (use the actual returned ID if different). All n members must ballot before aggregate decryption:

```sh
python -m treasury.member --name M1 --data-dir runtime/live1 --command ballot --vote-number 1 --vote 1
python -m treasury.member --name M2 --data-dir runtime/live1 --command ballot --vote-number 1 --vote 0
python -m treasury.member --name M3 --data-dir runtime/live1 --command ballot --vote-number 1 --vote 1
python -m treasury.member --name M4 --data-dir runtime/live1 --command ballot --vote-number 1 --vote 0
python -m treasury.member --name M5 --data-dir runtime/live1 --command ballot --vote-number 1 --vote 1
```

Contribute with M1/M3/M5 using the returned vote operation ID exactly as for a vault opening. Status is available with `--command status --operation OPERATION_ID`. The final tally is three and approval is true; individual plaintext votes never reach the server. Do not reuse an opening's proof in a vote.

## Run each attack live (evaluation: four steps, separate terminals)

This is how the Overview asks attacks to be shown. Use a fresh setup from [Manual independent processes](#manual-independent-processes) (`runtime/live1` below). Start Wireshark on the loopback adapter with `tcp.port == 5050 || tcp.port == 6000`. Every program writes `runtime/logs/<program>.log`; keep `server.log`, `M1.log` and `mallory.log` open. Long-running programs (server, mallory) each get their own terminal; stop them with Ctrl+C between the weak and secure runs.

Each attack follows the same steps: **1** say Mallory's goal and the weakness, **2** start with `--weak <name>` and run Mallory, **3** show the damage, **4** restart without `--weak`, run Mallory again, and point at the log line and the line of code that stops her.

### A1, unsigned handshake (mandatory)

1. Goal: read M1's login and change its signed request. Weakness: nobody signs the handshake (`--weak unsigned-handshake`).
2. Weak run:
   ```sh
   python -m treasury.server --data-dir runtime/live1 --weak unsigned-handshake
   python -m treasury.mallory --attack A1 --weak unsigned-handshake --tamper-request
   python -m treasury.member --name M1 --data-dir runtime/live1 --weak unsigned-handshake --port 6000 --command spend --amount 50 --reason pizza
   ```
3. Damage: `mallory.log` shows M1's login (`login_interactive_finish`) and requests in clear; Wireshark shows two TCP connections (M1→6000, Mallory→5050). Her change to the signed request is still caught: `server.log` shows `request signature or sequence verification FAILED` ([application.py:57](treasury/application.py#L57)).
4. Secure run (Ctrl+C both, then):
   ```sh
   python -m treasury.server --data-dir runtime/live1
   python -m treasury.mallory --attack A1
   python -m treasury.member --name M1 --data-dir runtime/live1 --port 6000
   ```
   `M1.log` shows `hs-server signature verification FAILED`; the check is `verify_signature` in [channel.py:203](treasury/channel.py#L203).

### A5, cheating member (mandatory)

1. Goal: a member breaks the vault opening without being caught. Weakness: decryption shares are sent without proof checks (`--weak no-proof`).
2. Weak run:
   ```sh
   python -m treasury.server --data-dir runtime/live1 --weak no-proof
   python -m treasury.member --name M1 --data-dir runtime/live1 --command open-vault
   python -m treasury.member --name M1 --data-dir runtime/live1 --command contribute --operation OPERATION_ID
   python -m treasury.member --name M2 --data-dir runtime/live1 --command contribute --operation OPERATION_ID
   python -m treasury.member --name M3 --data-dir runtime/live1 --command contribute --operation OPERATION_ID --cheat A5
   ```
   `--cheat A5` works for any member, e.g. `--name M4` if the examiner asks.
3. Damage: the operation state is `failed`; the vault does not open and `server.log` cannot say who cheated.
4. Secure run: restart the server without `--weak`, open a new operation, and repeat. M3's contribution is rejected with `decryption proof verification FAILED` ([application.py:176](treasury/application.py#L176)); then M4 contributes instead and the vault opens:
   ```sh
   python -m treasury.member --name M4 --data-dir runtime/live1 --command contribute --operation OPERATION_ID --output runtime/recovered.txt
   ```

### Bonus attack: A7, changed ballot

Our one bonus attack is A7, as in [the design sheet](docs/DESIGN_SHEET.md). A3 below is kept as extra evidence, not as the bonus.

**A7, changed ballot.** Goal: change M1's "no" ballot into "yes". Weakness: ballots are not signed (`--weak unsigned-ballots`). Both runs keep the unsigned handshake so that Mallory can reach the ballot; only the ballot signature changes.
```sh
python -m treasury.server --data-dir runtime/live1 --weak unsigned-handshake --weak unsigned-ballots
python -m treasury.member --name M1 --data-dir runtime/live1 --weak unsigned-handshake --weak unsigned-ballots --command spend
python -m treasury.mallory --attack A7 --weak unsigned-handshake
python -m treasury.member --name M1 --data-dir runtime/live1 --weak unsigned-handshake --weak unsigned-ballots --port 6000 --command ballot --vote-number N --vote 0
```
Then M2–M5 ballot directly (votes 1, 0, 1, 0, same `--weak` flags) and M1, M3, M5 contribute. Damage: the total is 3 instead of 2. Secure run: restart the server with only `--weak unsigned-handshake` (and drop `unsigned-ballots` from the members); M1's changed ballot is rejected with `ballot signature/encoding verification FAILED` ([application.py:206](treasury/application.py#L206)), M1 re-sends directly, and the total is 2.

**A3, short challenge (extra, not the bonus).** Goal: log in as M3 without M3's secret. Weakness: a 4-bit login challenge (`--weak short-challenge`).
```sh
python -m treasury.server --data-dir runtime/live1 --weak short-challenge
python -m treasury.member --name M3 --data-dir runtime/live1 --command a3 --attempts 256
```
Damage: `server.log` shows `login M3 OK` after a few guesses. Secure run: restart without `--weak` and use `--attempts 8`; every attempt fails because the challenge is 128 bits.

## Automated attack runs (backup)

Each command runs the weak and secure versions end to end with fresh data; use it to rehearse or as a fallback:

```sh
python -m treasury.demo A1
python -m treasury.demo A5
python -m treasury.demo A7
python -m treasury.demo A3
python -m treasury.demo replay
```

- A1: unsigned handshake lets Mallory see login traffic. Signed-request modification is still rejected. Secure handshake rejects Mallory's substituted key.
- A5: M3 multiplies its partial decryption by g in BOTH runs. Without proof checks vault authentication fails. Secure verification rejects M3, then M4 substitutes and recovery succeeds.
- A7: Mallory changes c2 to c2*g. The unsigned-ballot tally changes from two to three; signed ballots reject the change and tally two. Both comparisons deliberately keep the unsigned-handshake carrier constant to isolate ballot signatures. The separate A1 secure run proves the fully secure transport blocks interception.
- A3: owner's signing identity is available but its independent login secret is not read. A guessed 4-bit challenge can pass; the secure 128-bit trial rejects eight attempts. This is probabilistic evidence, not an exhaustive security proof.
- Replay: replaying an encrypted frame closes the connection on counter validation.

Weak flags are explicit local CLI options, logged and never accepted from remote application messages. Never use the demo modes with real secrets.

## Certificate refusal demo

```sh
python -m treasury.demo certs
```

Starts a secure server on a fresh setup. Genuine M1 logs in first as the control (`certificate verification OK peer=M1`). Then Mallory (`python -m treasury.mallory --attack bad-cert --cert FILE`) presents three bad member certificates, built in a temporary directory from public files only; the founder's files are never touched. The server refuses each, and `server.log` names the reason:

| Bad certificate | `server.log` line |
|---|---|
| M1's key signed by a fresh non-founder key | `certificate verification FAILED expected=M1 sig=...: certificate founder signature invalid` |
| M1's certificate with another GROUP | `certificate verification FAILED expected=M1 sig=...: certificate GROUP mismatch` |
| Founder-signed `server` certificate sent as a member (wrong name) | `certificate verification FAILED expected=member name=server sig=...: certificate identity is not a configured member` |

The checks are in [certificates.py](treasury/certificates.py) (`check_certificate`: GROUP, then name, expiry, founder signature) and [channel.py](treasury/channel.py) (`server_handshake`: name must be a configured member). `mallory.log` shows `bad-cert server REFUSED connection` three times.

## Wireshark evidence

Install Wireshark with loopback capture support. In PowerShell identify the current interface (10 was Npcap Loopback here):

```powershell
& 'C:\Program Files\Wireshark\tshark.exe' -D
python scripts/run_captures.py --scenario plain --interface 10
python scripts/run_captures.py --scenario secure --interface 10
python scripts/run_captures.py --scenario A1 --interface 10
python scripts/run_captures.py --scenario A3 --interface 10
python scripts/run_captures.py --scenario replay --interface 10
```

Linux: use `--interface lo --tshark /usr/bin/tshark`; macOS typically uses `lo0`. Required capture permission depends on the host. Each run stores a real pcapng, matching per-process logs, result and validation JSON with source hashes. Increase `--duration` if a scenario exceeds 45 seconds. Filter: `tcp.port == 5050 || tcp.port == 6000`. Follow TCP streams: plain exposes login/request; secure shows public handshake plus encrypted records; A1 has separate proxy legs; replay duplicates ciphertext and logs nonce rejection. Preserve old captures as historical evidence, not proof of final behavior. Fresh evidence is under `captures/integrated/`. The Overview lists six captures, while Milestone 1 makes A3/A4 conditional on selected attacks. A3 is included; A4 was not selected. Ask the TA whether the sixth A4 capture is still required; do not treat this discrepancy as resolved.

## Source map and security limits

`treasury/`: config/encoding, identities/certificates/channel/framing, login/requests, sharing/opening/vault, voting, application/ledger/client and CLI roles. `tests/` covers every contributor plus actual CLI subprocesses. `scripts/` generates evidence/design PDF. `runtime/` is ignored private state; `docs/` contains guides and the final report.

Founder and local filesystem are trusted. Process ownership is an application boundary, not an OS sandbox: separate OS accounts/ACLs are required against hostile same-machine users. Run ONE server per data directory; transactions serialize its threads and atomically replace state, but do not coordinate multiple server processes. Server state contains recovered vault bytes after authorized opening and needs protection. No guarantee of physical zeroization exists for immutable Python integers/bytes. No production hardening, external PKI or denial-of-service guarantees are claimed.

Signatures prove ballot origin, not that its plaintext is 0 or 1. A malicious member can encrypt another value; bounded tally recovery detects some invalid totals, but not every invalid ballot. A suitable zero-knowledge bit-validity proof is future work. All-n ballot collection can be stalled by an absent member. Threshold collusion can defeat privacy. Certificates expire; tests cover expiry and evaluation must use valid certificates.

## Evaluation and submission

See [live guide](docs/LIVE_EVALUATION_GUIDE.md), [technical guide](docs/TECHNICAL_GUIDE.md), [integration API](docs/INTEGRATION.md), [four-page design sheet](docs/DESIGN_SHEET.pdf) and [final report](docs/FINAL_IMPLEMENTATION_REPORT.md).

The team must make the repository private and invite the specified TA with explicit authorization, record each attack in at most three minutes, and rehearse the 15-minute evaluation. These administrative/manual tasks are not implied complete by passing tests. Dashboard work is on `feature/john-streamlit-dashboard` and uses owner-side clients without bypassing authentication.
