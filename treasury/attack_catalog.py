"""Presentation metadata, never evidence of a successful execution."""
SCENARIOS = {
    "A1": dict(name="Unsigned handshake", milestone="1", classification="Mandatory",
        weakness="unsigned-handshake", property="Channel authentication and confidentiality",
        weak="Mallory reads login traffic; changing the signed request is still rejected.",
        secure="The member rejects Mallory's substituted handshake.",
        protection="ECDSA signatures bind both ephemeral ECDH points and the member identity.",
        source="treasury/channel.py: member_handshake, _verify; treasury/requests.py: verify_request",
        math="ECDH alone does not authenticate a peer. Signing X and Y prevents substitution."),
    "A5": dict(name="Cheating decryption contributor", milestone="2", classification="Mandatory",
        weakness="no-proof", property="Correct threshold decryption",
        weak="M3's altered partial decryption is accepted; authenticated file recovery fails.",
        secure="M3's proof fails. M1, M2 and substitute M4 recover the original file.",
        protection="Chaum-Pedersen equality-of-discrete-log proofs, checked against signed commitments.",
        source="treasury/opening.py: verify_decryption_share; treasury/application.py: _operation; treasury/vault.py: open_vault",
        math="Check g^z = T1*h_i^e and c1^z = T2*d_i^e. Only verified d_i enter Lagrange combination."),
    "A7": dict(name="Changed encrypted ballot", milestone="3", classification="Optional bonus",
        weakness="unsigned-ballots (unsigned-handshake carrier in BOTH modes)", property="Ballot integrity",
        weak="Multiplying c2 by g changes the aggregate from 2 to 3.",
        secure="The ballot signature rejects the alteration; a legitimate resubmission restores total 2.",
        protection="Member ECDSA signatures bind the vote number and both ciphertext components.",
        source="treasury/voting.py: verify_ballot, aggregate_ciphertexts; treasury/mallory.py: proxy_connection",
        math="ElGamal is multiplicatively homomorphic: multiplying c2 by g adds one to the encoded vote. The secure panel tests ballot signatures; its carrier remains deliberately weak."),
    "A3": dict(name="Weak authentication challenge", milestone="1", classification="Optional bonus",
        weakness="short-challenge", property="Schnorr proof of knowledge",
        weak="A guessed 4-bit challenge may succeed within 256 attempts; show the actual count.",
        secure="Eight guesses of fresh 128-bit challenges are rejected.",
        protection="Fresh 128-bit interactive challenges.",
        source="treasury/attacks.py: run_attack_a3; treasury/application.py: _login; treasury/login.py: verify_interactive_login",
        math="Choose R=g^z*X^(-e'). Acceptance requires e=e'. Eight rejected attempts are an observation, not a proof of security. The educational attacker has M3's signing identity, but never loads its login secret."),
    "replay": dict(name="Encrypted-frame replay", milestone="1", classification="Required channel check",
        weakness="Not applicable: no weakened replay runner exists", property="Frame freshness",
        weak="Not available in the existing implementation.",
        secure="The duplicated encrypted frame is rejected by the receive counter.",
        protection="Strict directional nonce counters and AES-GCM authentication.",
        source="treasury/channel.py: SecureChannel.decrypt; treasury/mallory.py: proxy_connection",
        math="The receiver requires the next nonce. Reusing an earlier authenticated ciphertext does not satisfy that check."),
    "transport": dict(name="Plaintext versus encryption", milestone="1", classification="Required capture comparison",
        weakness="no-encryption", property="Transport confidentiality",
        weak="Both logins and signed requests complete with plaintext application frames.",
        secure="Both logins and signed requests complete over AES-GCM; inspect the matching capture for wire visibility.",
        protection="Transcript-bound ECDH/HKDF keys and directional AES-256-GCM.",
        source="treasury/demo.py: auth; treasury/channel.py: Session.send, Session.receive, derive_directional_keys",
        math="HKDF derives separate keys for each direction. Handshakes are public; subsequent application frames are encrypted."),
}
MODES = ("weak", "secure", "both")
ROLES = ("controller", "founder", "server", "M1", "M2", "M3", "M4", "M5", "M6", "M7", "M8", "mallory")


def validate_threshold(n, t):
    if type(n) is not int or type(t) is not int or not 1 <= t <= n <= 8:
        raise ValueError("Require integer 1 <= t <= n <= 8")


def validate_selection(scenario, mode):
    if scenario == "threshold" and mode == "secure":
        return
    if scenario not in SCENARIOS or mode not in MODES:
        raise ValueError("Unknown approved scenario or mode")
    if scenario == "replay" and mode != "secure":
        raise ValueError("Replay supports secure rejection only")


def validate_result(scenario, mode, result):
    """Reject malformed/discrepant runner output; expected values are not observations."""
    validate_selection(scenario, mode)
    if scenario == "threshold":
        validate_threshold(result.get("n"), result.get("t"))
        if result != dict(scenario="vault", n=result["n"], t=result["t"], combinations=2 if (result["n"], result["t"]) == (5, 3) else 1, recovery="verified"):
            raise ValueError("Measured threshold result differs from contract")
        return
    expected = {
        ("A1", "weak"): {"scenario": "A1", "login_exposed": True, "signed_request_tamper": "rejected"},
        ("A1", "secure"): {"scenario": "A1", "secure_handshake": "rejected"},
        ("A5", "weak"): {"scenario": "A5", "weak": "vault recovery failed"},
        ("A5", "secure"): {"scenario": "A5", "secure": "M3 rejected; M4 substituted; recovered"},
        ("A7", "weak"): {"scenario": "A7", "weak_total": 3},
        ("A7", "secure"): {"scenario": "A7", "signed_total": 2, "signed_tamper": "rejected"},
        ("replay", "secure"): {"scenario": "replay", "result": "nonce replay rejected"},
        ("transport", "weak"): {"scenario": "plain", "both_logins": "verified", "signed_requests": "accepted"},
        ("transport", "secure"): {"scenario": "secure", "both_logins": "verified", "signed_requests": "accepted"},
    }
    if scenario == "A3":
        key = "weak_attempts" if mode == "weak" else "secure_rejected_attempts"
        valid = (isinstance(result, dict) and set(result) == {"scenario", key} and result["scenario"] == "A3"
                 and type(result[key]) is int and (1 <= result[key] <= 256 if mode == "weak" else result[key] == 8))
    else:
        valid = result == expected.get((scenario, mode))
    if not valid:
        raise ValueError("Measured runner result differs from the expected scenario contract")
