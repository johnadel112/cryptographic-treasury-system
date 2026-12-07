# Fifteen-minute evaluation

The interface is the guide: start at Home and follow the sidebar in order. Run `start_demo.cmd` and open http://127.0.0.1:8500.

| Time | Page | Demonstration |
|---|---|---|
| 0-2 min | Founder Setup | Confirm replacement, then Initialize fresh treasury. Watch actual CLI completion events. Old keys, vaults and evidence are retained. |
| 2-4 min | M1 - Secure Channel and Login | Open M1 and M2. Use interactive and non-interactive Schnorr respectively; inspect signed Activity. |
| 4-7 min | M2 - Threshold Vault | Request one opening in M1. M1/M3 contribute, leaving 2/3 collecting. M5 contributes; retrieve and download the real file. |
| 7-10 min | M3 - Private Voting | All five owners cast encrypted ballots. Any three contribute to decrypt only the aggregate. |
| 10-15 min | Live Attacks | Run Both and Compare for A1 and A5. Explain the observed damage and rejection. Expand technical details only when asked. |

Five browser workspaces keep separate identities and authenticated sessions. The hub reads public observations and never signs as a member. Use the same operation ID across tabs. Member pages show accepted contributors, encrypted ballot progress and the next action.

Founder Setup provisions a new `generations/<random>/data` before switching processes. The old runtime remains intact. Confirmation is bound to the current generation, so an old request cannot silently replace a newer treasury. Setup failure before activation leaves the existing treasury running. The five member processes restart after activation; reload existing tabs. A fresh setup cannot start during an attack.

M2's **Examiner challenge: a different threshold** form runs the existing isolated CLI demonstration for 1 <= t <= n <= 8. Enter both values, confirm, then submit the form once. Results explicitly report the parameters that executed. It does not change the normal five browser workspaces.

Enable capture in Live Attacks / Run options before execution. Download actual captures and matching evidence from the collapsed logs panel or Evidence. Network Traffic distinguishes current session captures from historical integration captures and retains plaintext/encryption and replay tests. Laboratory ports are 15050/16000. Original CLI workflows use 5050/6000; stop the normal treasury before running those commands. Use Wireshark Follow TCP Stream with the matching filter.

A7 deliberately keeps an unsigned-handshake carrier in both comparison modes to isolate ballot signatures. A3 is probabilistic; failed attempts are observations, never a proof of security. Both warnings remain in the interface.
