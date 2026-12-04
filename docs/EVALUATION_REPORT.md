# Evaluation interface implementation report

Implementation branch: `feature/evaluation-laboratory`. Pre-change `main`: `ef7b2570a37aecf1225d9cbc77fa48a1267af348`. The user requested a commit and merge after validation; no remote publication is included.

## Reviewed requirements

Reviewed `docs/Overview.pdf`, `docs/Milestone_1.pdf`, `docs/Milestone_2.pdf` and `docs/Milestone_3.pdf`, together with the existing CLI runners, supervisor, member workspaces, attack implementations, tests and evaluation guides. The implementation retains the original cryptographic operations and independent role processes. Proof verification gained an optional public audit callback; its acceptance conditions remain the same.

## Implemented changes

- Dedicated A1, A5, A7 and A3 views driven by actual role logs, public responses and validated results. A1 separates confidentiality loss, request integrity and handshake rejection. A5 shows actual contribution responses, M4 replacement, recovery state and public Chaum-Pedersen checks. A7 charts only verified aggregate totals and retains the weakened-carrier warning. A3 displays actual completed attempts and archived run statistics, including failed/cancelled runs.
- Public proof observations record the two actual equality decisions and abbreviated public operands. No secret share, private key, master secret or individual plaintext ballot is added to the observations.
- Separate role log tabs, severity/text filters, raw downloads, refresh pause and timeline event filtering. Actual capture downloads supplement the existing evidence ZIP exports.
- Member operation IDs, accepted-member indicators and navy/cyan styling. Existing authenticated ballot counts, threshold progress, aggregate results and recovered-file download remain available.
- Explicitly confirmed fresh threshold setup for integer `1 <= t <= n <= 8`. The supervisor uses the original CLI setup and vault runner, a new random runtime directory, fixed localhost ports, the existing port lease, deadlines and cancellation. Existing normal treasury data is preserved.
- Updated presenter instructions, original terminal commands and the distinction between official 5050/6000 and isolated 15050/16000 workflows.

## Changed files

| Files | Purpose |
|---|---|
| `.streamlit/config.toml` | Shared dark navy/cyan theme |
| `dashboard/attack_views.py` | Public observation models, dedicated diagrams, comparisons and terminal inspector |
| `dashboard/hub.py` | Attack view integration, filters, capture downloads and fresh threshold controls |
| `dashboard/laboratory.py` | Confirmed threshold requests and evidence-path checks |
| `dashboard/app.py` | Operation IDs and member contribution indicators |
| `treasury/opening.py`, `treasury/application.py` | Public proof-check audit at the actual verifier |
| `treasury/attack_catalog.py`, `treasury/attack_lab.py` | Bounded threshold contract and isolated CLI execution |
| `tests/test_attack_views.py` | Observation, proof, failure-state, control, privacy and real threshold tests |
| `scripts/verify_lab_browser.py` | Real browser coverage for dedicated views and threshold controls; current Streamlit selectors |
| `README.md`, `docs/STREAMLIT_DASHBOARD.md`, `docs/LIVE_ATTACK_LAB.md`, `docs/MULTI_MEMBER_DEMO.md` | Usage and evaluation guidance |
| `docs/EVALUATION_REPORT.md` | This report |

## Validation

- Existing full suite: `python -m pytest -q` — **156 passed**, 472.93 seconds. One Streamlit/Pandas deprecation warning; no test failure.
- Added observation/control/UI tests: `python -m pytest tests/test_attack_views.py -q -k "not real_isolated"` — **10 passed**, 2 deselected.
- Added real CLI threshold tests: `python -m pytest tests/test_attack_views.py -q -k real_isolated` — **2 passed** (the two real threshold tests). Both 2-of-4 and 4-of-5 stayed collecting below threshold and recovered the original bytes at threshold, with actual proof observations.
- `git diff --check` passed.
- Browser validation details are recorded below after the final run.

## Practical limits

- Diagrams summarize observed events; they are not packet-by-packet animations. Use the matching capture to correlate individual TCP streams.
- Eight-digit public operand labels cannot independently reproduce the proof calculation. Malformed inputs rejected before the equations have no equation observation; weak checks are explicitly marked skipped.
- The terminal inspector shows the last 160 matching lines per role and enforces a 20 MB file ceiling. The lifecycle timeline is bounded to 250 events. A3 history covers the latest 100 archived runs.
- A3 is probabilistic. An exhausted weak attempt budget is unverified, never replaced with a fabricated success. A handful of secure rejections does not prove security.
- Threshold examiner runs use independent authenticated CLIs rather than extra browser workspaces. The normal interactive treasury remains five fixed owners. A fresh normal workspace still uses the documented stop/new-runtime launch sequence; no old keys or evidence are deleted by the UI.
- A7's signed-ballot comparison deliberately retains an unsigned handshake carrier. The existing lack of a ballot bit-validity proof remains outside this interface change.
- Capture availability depends on local Wireshark/Npcap. Unavailable or unverified captures remain labeled accordingly.

