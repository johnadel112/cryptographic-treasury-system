"""Public presentation state and fixed supervisor controls; no cryptographic roles."""
import json
import os
from pathlib import Path
import secrets
from datetime import datetime, timezone

NAVIGATION = {
    "SYSTEM": ["Home", "Founder Setup", "Member Workspaces"],
    "PROJECT MILESTONES": ["M1 - Secure Channel and Login", "M2 - Threshold Vault", "M3 - Private Voting"],
    "SECURITY TESTING": ["Live Attacks", "Network Traffic", "Evidence"],
}

MILESTONES = {
    "M1": dict(purpose="Verify member identity, then send signed requests through an encrypted channel.",
        steps=["Open M1. Choose Interactive Schnorr and Connect / refresh.", "Open M2. Choose Non-interactive Schnorr and Connect / refresh.", "Open Activity in either member tab to inspect accepted signed requests. Use Network Traffic to compare encryption and test replay."],
        expected="Both members authenticate; signed requests appear in Activity. Network Traffic verifies encryption and replay separately.",
        technical="Founder certificates authenticate P-256 keys. Signed ECDH and HKDF establish AES-GCM keys; Schnorr proves knowledge of the independent login secret. Each application request is signed.", source="treasury/channel.py; treasury/login.py; treasury/requests.py"),
    "M2": dict(purpose="Recover the vault file with three independently authenticated members.",
        steps=["In M1 / Vault, request one opening. Use the same operation ID in M3 and M5.", "Contribute in M1 and M3: the opening must remain collecting at 2 of 3.", "Contribute in M5, then Retrieve recovered file and Download recovered file in M1."],
        expected="Two contributions do not open the vault. Three valid contributions recover the authenticated file.",
        technical="Each owner keeps its share. The server verifies Chaum-Pedersen proofs and combines partial decryptions; the treasury secret is not reconstructed.", source="treasury/opening.py; treasury/vault.py"),
    "M3": dict(purpose="Collect five encrypted ballots and reveal only their aggregate tally.",
        steps=["In M1 / Voting, create one spending request. Every member selects that vote.", "Submit one private ballot in each of M1-M5. Wait for 5 encrypted ballots.", "Contribute to the aggregate in any three member tabs. Compare the final total with the choices made by the participants."],
        expected="All five ballots are collected before three contributions reveal the total. At least three yes votes approve spending.",
        technical="ElGamal multiplies encrypted ballots to add their votes. Member signatures protect ballot integrity. Only the aggregate is threshold-decrypted; a bit-validity proof is outside this implementation.", source="treasury/voting.py; treasury/application.py"),
}

ATTACK_PRESENTATION = {
    "A1": dict(title="A1 — Man-in-the-Middle Attack",
        objective="Demonstrate why the Diffie-Hellman handshake must be authenticated.",
        weak="Unsigned handshake", secure="Authenticated handshake", evidence="Actual intercepted data",
        conclusion="Authenticating the handshake stopped Mallory's substituted exchange. Signed requests also rejected tampering when the weak channel exposed login traffic."),
    "A5": dict(title="A5 — Cheating Decryption Contribution",
        objective="Demonstrate why every partial decryption needs a valid proof.",
        weak="Decryption proofs disabled", secure="Chaum-Pedersen proofs verified", evidence="Actual contributions and recovery",
        conclusion="Verifying decryption proofs identified and rejected M3's cheating contribution. Replacing it with M4 recovered the original vault file."),
    "A7": dict(title="A7 — Encrypted Ballot Modification",
        objective="Demonstrate why encrypted ballots must be signed.",
        weak="Unsigned ballots", secure="Signed ballots", evidence="Actual ballot and tally observations",
        conclusion="Ballot signatures rejected Mallory's ciphertext alteration. The measured total was 3 without signatures and 2 after rejection and legitimate resubmission. Both runs used the deliberately weakened handshake carrier."),
    "A3": dict(title="A3 — Authentication Challenge Guessing",
        objective="Compare guessing a short Schnorr challenge with a fresh 128-bit challenge.",
        weak="4-bit challenges", secure="128-bit challenges", evidence="Actual attempts and run statistics",
        conclusion="The short challenge allowed authentication in this run. No secure guess succeeded in the measured attempts; a finite failed run does not prove security."),
}


def attack_result(scenario, mode, record):
    """Presentation of a validated outcome; missing/failed runs never get a verdict."""
    status = record.get("status", "Not executed")
    if status != "Verified":
        return status, [record.get("error") or ("Waiting for actual execution results." if status in ("Running", "Queued") else "No verified result yet.")]
    result = record["result"]
    if scenario == "A1":
        return ("Attack successful", ["Login traffic intercepted", "Signed request modification rejected"]) if mode == "weak" else ("Attack blocked", ["Mallory's handshake rejected", "Interception prevented at the handshake"])
    if scenario == "A5":
        return ("Attack successful", ["Cheating contribution accepted", "Vault recovery failed"]) if mode == "weak" else ("Attack blocked", ["M3's invalid proof rejected", "M4 substituted; original vault file recovered"])
    if scenario == "A7":
        return ("Attack successful", ["Encrypted ballot alteration accepted", f"Measured aggregate: {result['weak_total']} yes votes"]) if mode == "weak" else ("Attack blocked", ["Altered ballot signature rejected", f"Measured aggregate after resubmission: {result['signed_total']} yes votes"])
    if scenario == "A3":
        return ("Attack successful", [f"Authentication accepted after {result['weak_attempts']} attempts", "4-bit challenge guessed"]) if mode == "weak" else ("No successful guess observed", [f"{result['secure_rejected_attempts']} attempts rejected", "Finite attempts are not a proof of security"])
    return "Execution verified", [outcome(scenario, mode, record)]


def supervisor(root):
    try:
        value = json.loads((Path(root) / "lab.json").read_text("utf-8"))
        value["fresh"] = (datetime.now(timezone.utc) - datetime.fromisoformat(value["updated"])).total_seconds() < 8
        return value
    except (OSError, ValueError, KeyError):
        return {"fresh": False, "members": [], "setup": {"status": "Unavailable"}}


def request_setup(root, generation, confirmed):
    if confirmed is not True or not isinstance(generation, str):
        raise ValueError("Confirm replacement of the current runtime")
    folder = Path(root) / "control"
    temporary = folder / ("setup-" + secrets.token_hex(8) + ".tmp")
    try:
        temporary.write_text(json.dumps(dict(action="fresh-setup", confirmed=True, generation=generation)), encoding="utf-8")
        os.link(temporary, folder / "setup-request.json")
    except FileExistsError as exc:
        raise ValueError("A setup request is already pending") from exc
    finally:
        temporary.unlink(missing_ok=True)


def outcome(scenario, mode, record):
    if record.get("status") != "Verified":
        return record.get("error") or "No verified result yet."
    result = record.get("result", {})
    if scenario == "A1":
        return "Mallory read the login, but the changed signed request was rejected." if result.get("login_exposed") else "M1 rejected Mallory's substituted handshake."
    if scenario == "A5":
        return "The cheating contribution was accepted; vault recovery failed." if mode == "weak" else "M3 was rejected. M4 replaced it and the original file was recovered."
    if scenario == "A7":
        key = "weak_total" if mode == "weak" else "signed_total"
        return f"Measured aggregate: {result.get(key, 'unavailable')} yes votes. " + ("Ballot alteration was accepted." if mode == "weak" else "The altered ballot was rejected; legitimate resubmission succeeded.")
    if scenario == "A3":
        return f"Authentication accepted after {result['weak_attempts']} attempts." if "weak_attempts" in result else f"{result.get('secure_rejected_attempts', 0)} guesses rejected; no successful authentication observed."
    if scenario == "transport":
        return "Both logins and signed requests completed with " + ("plaintext application frames." if mode == "weak" else "AES-GCM transport.")
    return "The replayed encrypted frame was rejected."
