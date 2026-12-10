"""Assignment-only loopback A1 and encrypted-frame replay/tamper evidence harness.

Reads no identity files. Certificates are forwarded from the real peers; the
bad-cert mode reads only the one public certificate file named on its command line.
"""
import argparse
import json
from pathlib import Path
import select
import socket

from cryptography.hazmat.primitives.asymmetric import ec

from .channel import (SecureChannel, derive_directional_keys, generate_p256_keypair,
                      load_point, point_hex)
from .config import G, P, GROUP, HOST, MALLORY_PORT, SERVER_PORT, SOCKET_TIMEOUT_SECONDS
from .encoding import canonical_json
from .framing import ProtocolError, decode_json, recv_frame, recv_json, send_frame, send_json
from .logging_utils import get_logger


def a1_handshake(member, server, log):
    hello = recv_json(member)
    if not isinstance(hello, dict) or set(hello) != {"cert", "X"}:
        raise ProtocolError("expected member hello")
    name = hello["cert"]["name"]
    original_X = hello["X"]
    member_point = load_point(original_X)
    upstream_secret, upstream_public = generate_p256_keypair()
    replaced_X = point_hex(upstream_public)
    send_json(server, {"cert": hello["cert"], "X": replaced_X})
    log.info("A1 replaced member X=%s with X=%s", original_X[:8], replaced_X[:8])
    reply = recv_json(server)
    if not isinstance(reply, dict) or "Y" not in reply:
        raise ProtocolError("server did not return handshake")
    original_Y = reply["Y"]
    server_point = load_point(original_Y)
    downstream_secret, downstream_public = generate_p256_keypair()
    replaced_Y = point_hex(downstream_public)
    forged = dict(reply, Y=replaced_Y)
    # Preserve any real signature: it cannot authenticate these substituted points.
    send_json(member, forged)
    log.info("A1 replaced server Y=%s with Y=%s; cannot forge hs-server signature", original_Y[:8], replaced_Y[:8])
    finish = recv_json(member)
    if finish is None:
        log.info("A1 BLOCKED: member closed during server handshake authentication")
        return None
    send_json(server, finish)
    down_m2s, down_s2m = derive_directional_keys(
        downstream_secret.exchange(ec.ECDH(), member_point),
        name, original_X, replaced_Y)
    up_m2s, up_s2m = derive_directional_keys(
        upstream_secret.exchange(ec.ECDH(), server_point),
        name, replaced_X, original_Y)
    log.warning("A1 two independent channels established; confidentiality lost group=%s", GROUP)
    return SecureChannel(down_s2m, down_m2s), SecureChannel(up_m2s, up_s2m)


def present_bad_certificate(cert_path, server_port, log) -> bool:
    """Send a member hello carrying one public certificate file; True if refused."""
    cert = json.loads(Path(cert_path).read_text("utf-8"))
    if not isinstance(cert, dict):
        raise ValueError("certificate file must hold a JSON object")
    _, public = generate_p256_keypair()  # fresh ephemeral; Mallory owns no member key
    X = point_hex(public)
    with socket.create_connection((HOST, server_port), timeout=SOCKET_TIMEOUT_SECONDS) as server:
        send_json(server, {"cert": cert, "X": X})
        log.warning("bad-cert sent name=%s group=%s sig=%s X=%s", cert.get("name"),
                    cert.get("group"), str(cert.get("sig"))[:8], X[:8])
        reply = recv_json(server)
    refused = reply is None
    log.info("bad-cert server %s connection", "REFUSED" if refused else "ACCEPTED")
    return refused


def proxy_connection(member, server, attack, log, *, tamper_request=False):
    channels = None
    try:
        if attack in ("A1", "A7"):
            channels = a1_handshake(member, server, log)
            if channels is None:
                return
        else:
            # Transparent authenticated handshake; Mallory learns no session key.
            for source, target in ((member, server), (server, member), (member, server)):
                frame = recv_frame(source)
                if frame is None:
                    raise ProtocolError("peer closed during handshake relay")
                send_frame(target, frame)
        injected = False
        while True:
            ready, _, _ = select.select([member, server], [], [], SOCKET_TIMEOUT_SECONDS)
            if not ready:
                raise ProtocolError("proxy idle timeout")
            for source in ready:
                target = server if source is member else member
                frame = recv_frame(source)
                if frame is None:
                    log.info("peer closed; proxy connection ends")
                    return
                if channels:
                    downstream, upstream = channels
                    reader, writer = (downstream, upstream) if source is member else (upstream, downstream)
                    clear = reader.decrypt(frame)
                    message = decode_json(clear)
                    log.warning("A1 PLAINTEXT %s: %s", "member->server" if source is member else "server->member", canonical_json(message).decode())
                    if source is member and tamper_request and not injected and message.get("op") == "spend":
                        message["body"]["amount"] += 1
                        clear = canonical_json(message)
                        injected = True
                        log.warning("A1 changed signed request amount; original signature preserved")
                    if source is member and attack == "A7" and not injected and message.get("type") == "ballot":
                        message["c2"] = format(int(message["c2"], 16) * G % P, "x")
                        clear = canonical_json(message)
                        injected = True
                        log.warning("A7 changed c2 := c2*g; original signature preserved if present")
                    send_frame(target, writer.encrypt(clear))
                elif source is member and not injected:
                    injected = True
                    if attack == "replay-frame":
                        send_frame(target, frame)
                        send_frame(target, frame)
                        log.warning("resent exact encrypted frame nonce=%d", int.from_bytes(frame[:12], "big"))
                    else:
                        if len(frame) < 28:
                            raise ProtocolError("encrypted frame too short for demo")
                        changed = frame[:-1] + bytes([frame[-1] ^ 1])
                        send_frame(target, changed)
                        log.warning("changed encrypted frame authentication tag nonce=%d", int.from_bytes(frame[:12], "big"))
                else:
                    send_frame(target, frame)
    finally:
        if channels:
            for channel in channels:
                channel.close()
        member.close()
        server.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Local treasury attack demonstration")
    parser.add_argument("--attack", required=True, choices=["A1", "A7", "replay-frame", "tamper-frame", "bad-cert"])
    parser.add_argument("--cert", type=Path, help="bad-cert: public certificate JSON to present to the server")
    parser.add_argument("--weak", choices=["unsigned-handshake"],
                        help="labels the weak A1 run; peers must also enable this flag")
    parser.add_argument("--tamper-request", action="store_true", help="A1: change one signed spending request")
    parser.add_argument("--port", type=int, default=MALLORY_PORT)
    parser.add_argument("--server-port", type=int, default=SERVER_PORT)
    args = parser.parse_args()
    if not all(1 <= port <= 65535 for port in (args.port, args.server_port)):
        parser.error("ports must be in 1..65535")
    if args.weak and args.attack not in ("A1", "A7"):
        parser.error("--weak unsigned-handshake is for A1 only")
    if (args.attack == "bad-cert") != (args.cert is not None):
        parser.error("--cert is required with, and only with, --attack bad-cert")
    log = get_logger("mallory")
    try:
        if args.attack == "bad-cert":
            refused = present_bad_certificate(args.cert, args.server_port, log)
            print(json.dumps({"attack": "bad-cert", "refused": refused}))
            return
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind((HOST, args.port))
            listener.listen(1)
            log.info("listening on %s:%d attack=%s mode=%s", HOST, args.port, args.attack, args.weak or "secure comparison")
            member, address = listener.accept()
            member.settimeout(SOCKET_TIMEOUT_SECONDS)
            try:
                with socket.create_connection((HOST, args.server_port), timeout=SOCKET_TIMEOUT_SECONDS) as server:
                    log.info("two local TCP connections: member=%s server=%s:%d", address, HOST, args.server_port)
                    proxy_connection(member, server, args.attack, log, tamper_request=args.tamper_request)
            finally:
                member.close()
    except (OSError, ValueError, KeyError, TypeError, ProtocolError) as exc:
        log.error("demo connection stopped: %s", exc)
        parser.exit(1)


if __name__ == "__main__":
    main()
