# Simplified evaluation UI report

Implementation branch: `feature/simple-evaluation-ui`. This change is prepared for review before merging.

## What changed

- Nine pages grouped under System, Project Milestones and Security Testing. Home provides a timed route. Milestone pages show observed status, numbered actions, member links, expected results and collapsed technical details.
- Founder Setup requires confirmation tied to the current generation. The supervisor invokes the existing server/member identity programs and founder CLI in a new directory, then restarts the server and five member processes while keeping the hub alive. Old runtimes and evidence remain intact. The active generation survives supervisor restarts. Reports from other generations are excluded.
- A1/A5/A7/A3 share one results-first layout and a primary Run Both and Compare button. Technical diagrams, equations, public operands, source references, logs, timeline and downloads remain available in collapsed sections. Expected outcomes are never used as observations.
- Member Overview is shorter and shows authentication, vault/voting status and the next action. Independent sessions, fixed identities, accepted contribution lists, encrypted ballot counts and recovered-file downloads remain intact.
- Network Traffic retains real plaintext/encryption and replay tests. Current-session captures are separated from historical evidence. Capture availability and verification are labeled honestly.
- The configurable threshold demonstration is now in M2. Both values are submitted together through a form with stable widget keys, replacing the earlier rerun-sensitive controls.

## Scope and safety

The cryptographic algorithms, protocol handlers, attack implementations and CLI programs are unchanged. The only changed file under `treasury/` is `lab.py`, for the required supervisor lifecycle and public setup progress. UI code never loads private owner files. Setup accepts a fixed action, explicit confirmation and an expected generation; it does not accept commands, executable names or remote targets. All networking remains localhost-only. The previous 5050/6000 CLI and 15050/16000 attack workflows remain available.

## Verification

- Full regression run: **172 passed**, one existing Streamlit/Pandas deprecation warning, 473.28 seconds.
- Updated setup tests: **5 passed**, including real identity provisioning, old-runtime preservation, five-owner restart, failure before activation, stale confirmation rejection, pointer validation and generation-filtered public observations.
- Threshold form regression: **1 passed**, verifying that 4-of-5 input fields (n=5, t=4) submit exactly n=5, t=4 together; no reset to the default threshold.
- `git diff --check` passed.
- Real Edge/Playwright end-to-end run passed: `python scripts/verify_lab_browser.py --attack-lab --server-port 7050 --hub-port 8700 --member-base-port 8701`. It verified fresh UI setup, preservation of the old runtime, five member workspaces, both login methods, vault threshold and downloaded bytes, private voting with aggregate 3, member relaunch, all milestone pages, A1/A5/A7/A3 weak/secure comparisons, transport/replay checks, evidence ZIP privacy, 2-of-4 form submission and recovery, cancellation/reset and unchanged normal data during attacks.
- Eight attack captures (weak/secure for A1/A5/A7/A3) were actually generated and verified. Transport/replay ran without capture selected and are correctly recorded as Not requested.
- Observed A7 totals were 3 unsigned versus 2 signed. A3 succeeded after 5 weak attempts; 8 secure guesses were rejected. These are this run's observations, not universal guarantees.
- Browser JSON, matching logs/captures and screenshots are under `runtime/lab-browser-6338604fa0/`; the summary is `browser-result.json`. Runtime artifacts are local and ignored by Git. Earlier browser runs revealed stale test expectations and rapid-interaction timing issues; the final complete run passed.
- A separate preview is running at http://127.0.0.1:8900 with normal treasury port 9050 and member ports 8901-8905, under `runtime/simple-evaluation-preview`. Existing default-port processes were left untouched. Original CLI defaults remain 5050/6000.

## Files

`dashboard/hub.py`, `dashboard/evaluation.py`, `dashboard/app.py`, `dashboard/laboratory.py`, `treasury/lab.py`, `tests/test_evaluation_flow.py`, updated UI selectors in `tests/test_lab.py`, `tests/test_attack_lab.py`, `tests/test_attack_views.py`, `scripts/verify_lab_browser.py`, `README.md`, `docs/STREAMLIT_DASHBOARD.md`, `docs/LIVE_ATTACK_LAB.md`, `docs/MULTI_MEMBER_DEMO.md`, and this report.

## Limits

Founder Setup provisions the normal 3-of-5 treasury; alternative n/t values execute in the isolated CLI demonstration and do not create extra browser workspaces. Existing member tabs must reload after a runtime switch. Setup progress comes from actual subprocess starts/completions; certificates, sharing and vault creation occur within one founder invocation, so no invented sub-step percentage is shown. The setup log is available for the actual certificate and signed-vault messages.

Hub milestone status is explicitly member-reported and may be stale until a member tab refreshes. A7 intentionally uses an unsigned-handshake carrier in both modes to isolate ballot signatures. Finite failed A3 guesses are not a security proof. Packet capture requires a working local Wireshark/Npcap installation; unavailable captures are never substituted.
