"""Owned subprocess orchestration, hosted by treasury.lab, never by Streamlit.

Only the existing Demo operations are executed. No member client or private-file
reader is imported here. The normal treasury directory is never passed to Demo.
"""
from collections import deque
from datetime import datetime, timezone
import json
import hashlib
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time

from .attack_catalog import ROLES, validate_selection, validate_result, validate_threshold
from .demo import Demo
from .lab import atomic_json

BASE = Path(__file__).resolve().parents[1]
PORTS = (15050, 16000)
MAX_SECONDS = 240


def utc():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Cancelled(Exception):
    pass


class ObservedDemo(Demo):
    """Same scenarios, with cancellable independent processes and public events."""
    def __init__(self, root, cancel, timeout=MAX_SECONDS, n=5, t=3):
        super().__init__(root, n, t, server_port=PORTS[0], mallory_port=PORTS[1])
        self.cancel = cancel
        self.deadline = time.monotonic() + timeout
        self.events = deque(maxlen=250)
        self.children = []

    def emit(self, stage, **values):
        event = dict(time=utc(), stage=stage, **values)
        self.events.append(event)
        with (self.root / "events.jsonl").open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(event) + "\n")
        with (self.logs / "controller.log").open("a", encoding="utf-8") as stream:
            stream.write(f"controller {event['time']} {stage} {json.dumps(values)}\n")

    def check(self):
        if self.cancel.is_set():
            raise Cancelled("Stopped by presenter; results are unverified")
        if time.monotonic() >= self.deadline:
            raise TimeoutError("Execution deadline exceeded; results are unverified")
        if sum(p.stat().st_size for p in self.logs.iterdir() if p.is_file()) > 20_000_000:
            raise RuntimeError("Scenario output limit exceeded")

    def spawn(self, module, args, out, err):
        self.check()
        if module not in ("server", "member", "founder", "mallory"):
            raise ValueError("Unapproved executable module")
        process = subprocess.Popen([sys.executable, "-m", "treasury." + module, *args],
            cwd=BASE, env=self.env, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
        self.processes.append(process)
        self.children.append(process)
        self.emit("Process started", role=module, pid=process.pid)
        return process

    def run(self, module, *args, success=True):
        self.count += 1
        output = self.logs / f"{self.count:03d}-{module}.stdout"
        error = self.logs / f"{self.count:03d}-{module}.stderr"
        with output.open("w", encoding="utf-8") as out, error.open("w", encoding="utf-8") as err:
            process = self.spawn(module, args, out, err)
            while process.poll() is None:
                self.check()
                time.sleep(.05)
        result = subprocess.CompletedProcess(process.args, process.returncode,
            output.read_text("utf-8"), error.read_text("utf-8"))
        self.emit("Process exited", role=module, pid=process.pid, returncode=process.returncode)
        if success != (result.returncode == 0):
            raise RuntimeError(f"{module} unexpected exit {result.returncode}: {result.stderr[-1500:]}")
        return result

    def launch(self, module, *args):
        if module == "mallory":
            args = (*args, "--port", str(self.mallory_port), "--server-port", str(self.server_port))
        output = (self.logs / f"{module}.process-output").open("a", encoding="utf-8")
        self.streams.append(output)
        path = self.logs / f"{module}.log"
        before = path.stat().st_size if path.exists() else 0
        process = self.spawn(module, args, output, output)
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            self.check()
            if process.poll() is not None:
                raise RuntimeError(f"{module} exited before listening; inspect its log")
            if path.exists():
                with path.open("rb") as stream:
                    stream.seek(before)
                    if b"listening on" in stream.read(65536):
                        self.emit("Listener ready", role=module, pid=process.pid)
                        return process
            time.sleep(.05)
        raise TimeoutError(f"{module} listener startup timed out")

    def setup(self):
        self.emit("Identity setup started")
        super().setup()
        self.emit("Identity setup completed", members=self.n, threshold=self.t)

    def member(self, name="M1", command="login", *args, **kwargs):
        self.emit("Member action started", member=name, action=command)
        response = super().member(name, command, *args, **kwargs)
        public = {k: v for k, v in response.get("result", {}).items()
                  if k in ("id", "state", "contribution_count", "ballot_count", "total", "approved")}
        self.emit("Member action returned", member=name, action=command,
                  accepted=response.get("ok", False), result=public,
                  error=response.get("error", "")[:200])
        return response

    def stop(self):
        for process in self.processes:
            if process.poll() is None:
                process.terminate()
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=2)
        self.processes.clear()
        for stream in self.streams:
            stream.close()
        self.streams.clear()
        self.emit("Owned processes cleaned up")


def capture_available():
    """Discover a local executable and loopback adapter; no UI executable/target input."""
    executable = shutil.which("tshark")
    if not executable:
        candidate = Path(r"C:\Program Files\Wireshark\tshark.exe")
        executable = str(candidate) if candidate.is_file() else None
    if not executable:
        return {"available": False, "reason": "tshark is not installed"}
    capture_executable = shutil.which("dumpcap")
    if not capture_executable:
        sibling = Path(executable).with_name("dumpcap.exe" if os.name == "nt" else "dumpcap")
        capture_executable = str(sibling) if sibling.is_file() else None
    if not capture_executable:
        return {"available": False, "reason": "dumpcap is unavailable; install the Wireshark capture component"}
    try:
        result = subprocess.run([executable, "-D"], capture_output=True, text=True, timeout=8,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
        for line in result.stdout.splitlines():
            if "loopback" in line.lower() or " lo " in line or " lo0 " in line:
                number = line.split(".", 1)[0]
                if number.isdigit():
                    return {"available": True, "executable": executable, "capture_executable": capture_executable, "interface": number,
                            "description": line}
        return {"available": False, "reason": "No accessible loopback capture adapter"}
    except (OSError, subprocess.SubprocessError) as exc:
        return {"available": False, "reason": str(exc)}


class Capture:
    def __init__(self, demo, enabled, capability):
        self.demo, self.capability = demo, capability
        self.process = None
        self.stream = None
        self.path = demo.root / "traffic.pcapng"
        self.metadata = {"status": "Not requested" if not enabled else "Unavailable",
                         "filter": "tcp port 15050 or tcp port 16000"}
        if not enabled:
            return
        if not capability["available"]:
            self.metadata["reason"] = capability["reason"]
            return
        try:
            self.stream = (demo.logs / "capture.stderr").open("w", encoding="utf-8")
            # Start dumpcap directly so no untracked capture grandchild survives cancellation.
            self.process = subprocess.Popen([capability["capture_executable"], "-i", capability["interface"],
                "-f", self.metadata["filter"], "-a", "duration:245", "-a", "filesize:10000",
                "--update-interval", "100", "-w", str(self.path)], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=self.stream, creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline:
                demo.check()
                if "Capturing on" in (demo.logs / "capture.stderr").read_text("utf-8", errors="replace"):
                    self.metadata.update(status="Capturing", interface=capability["description"])
                    return
                if self.process.poll() is not None:
                    break
                time.sleep(.1)
            self.metadata["reason"] = "Capture did not become ready; cryptographic execution continues"
        except (OSError, subprocess.SubprocessError) as exc:
            self.metadata["reason"] = str(exc)
        except BaseException:
            if self.process and self.process.poll() is None:
                self.process.terminate()
                self.process.wait(timeout=3)
            if self.stream:
                self.stream.close()
            raise

    def stop(self, scenario, mode):
        if self.process and self.process.poll() is None:
            # Let the capture writer drain its final packet batch before terminating our process.
            time.sleep(1)
            self.process.terminate()
            try:
                self.process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=3)
        if self.stream:
            self.stream.close()
        if self.metadata["status"] != "Capturing":
            return
        try:
            from scripts.run_captures import inspect_capture
            kind = ("plain" if mode == "weak" else "secure") if scenario == "transport" else scenario
            # A1 secure stops before opening application connections. Its packet count is still measured.
            if scenario == "A1" and mode == "secure":
                kind = "A1-secure"
            measured = inspect_capture(self.capability["executable"], self.path, kind,
                                       display_filter="(tcp.port == 15050 || tcp.port == 16000)")
            self.metadata.update(status="Verified capture", bytes=self.path.stat().st_size, **measured)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
            self.metadata.update(status="Capture unverified", reason=str(exc)[:500])


class AttackLab:
    def __init__(self, root, *, forbidden_ports=(), timeout=MAX_SECONDS):
        self.root = Path(root).resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        (self.root / "request.json").unlink(missing_ok=True)
        self.forbidden_ports = set(forbidden_ports)
        self.timeout = timeout
        self.lock = threading.RLock()
        self.cancel = threading.Event()
        self.thread = None
        self.port_lease = None
        self.state = {"active": False, "runs": {}, "message": "Not executed"}
        self.capability = capture_available()
        self.state["capture_capability"] = {k: v for k, v in self.capability.items() if not k.endswith("executable")}
        self.publish()

    def publish(self):
        with self.lock:
            atomic_json(self.root / "status.json", dict(self.state, updated=utc()))

    def start(self, scenario, mode, capture=False, *, n=5, t=3):
        validate_selection(scenario, mode)
        validate_threshold(n, t)
        if scenario != "threshold" and (n, t) != (5, 3):
            raise ValueError("Attack comparisons require 3 of 5")
        if type(capture) is not bool:
            raise ValueError("capture must be boolean")
        with self.lock:
            if self.thread and self.thread.is_alive():
                raise ValueError("A demonstration is already running")
            if self.forbidden_ports.intersection(PORTS):
                raise ValueError("Laboratory ports overlap the normal treasury; choose normal ports outside 15050/16000")
            # A cross-process lease covers the setup window before either socket listens.
            from .lab import Lab
            lease = Lab(BASE / "runtime" / "attack-port-lease")
            try:
                lease.acquire_lock()
                for port in PORTS:
                    with socket.socket() as sock:
                        # Match the Unix listeners: closed connections may remain
                        # in TIME_WAIT, but an active listener must still reject bind.
                        # Windows SO_REUSEADDR can steal live bindings; never use it here.
                        if os.name != "nt":
                            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                        sock.bind(("127.0.0.1", port))
            except (OSError, ValueError) as exc:
                if lease.lockfile:
                    lease.lockfile.close()
                raise ValueError("Isolated ports are occupied or another laboratory owns them; no process was terminated") from exc
            self.port_lease = lease.lockfile
            self.cancel.clear()
            modes = ("weak", "secure") if mode == "both" else (mode,)
            self.state.update(active=True, message="Starting isolated demonstration")
            runs = self.state["runs"].setdefault(scenario, {})
            for phase in modes:
                runs[phase] = {"status": "Queued", "scenario": scenario, "mode": phase}
            try:
                self.publish()
                self.thread = threading.Thread(target=self._execute, args=(scenario, modes, capture, n, t), daemon=True)
                self.thread.start()
            except BaseException:
                self.state["active"] = False
                self.port_lease.close()
                self.port_lease = None
                raise

    def _execute(self, scenario, modes, capture, n=5, t=3):
        try:
            for mode in modes:
                if self.cancel.is_set():
                    with self.lock:
                        self.state["runs"][scenario][mode].update(status="Cancelled", error="Cancelled before setup")
                    continue
                run_id = scenario + "-" + mode + "-" + secrets.token_hex(8)
                root = self.root / "runs" / run_id
                started = time.monotonic()
                record = dict(id=run_id, scenario=scenario, mode=mode, status="Running", started=utc(), elapsed=0)
                with self.lock:
                    self.state["runs"][scenario][mode] = record
                demo = None
                packet = None
                try:
                    demo = ObservedDemo(root, self.cancel, self.timeout, n, t)
                    demo.emit("Laboratory initialized", server_port=PORTS[0], mallory_port=PORTS[1])
                    demo.setup()
                    packet = Capture(demo, capture, self.capability)
                    with self.lock:
                        record["capture"] = packet.metadata.copy()
                    demo.emit("Demonstration started", scenario=scenario, mode=mode)
                    if scenario == "threshold":
                        result = demo.vault()
                    elif scenario == "transport":
                        result = demo.auth(mode == "weak")
                    elif scenario == "replay":
                        result = demo.replay()
                    else:
                        result = getattr(demo, scenario.lower())(mode)
                    demo.check()
                    demo.emit("Security assertions completed", result=result)
                    atomic_json(root / "result.json", result)
                    # Parse the actual stored result; no historical evidence path is consulted.
                    measured = json.loads((root / "result.json").read_text("utf-8"))
                    validate_result(scenario, mode, measured)
                    if scenario == "threshold" and (measured["n"], measured["t"]) != (n, t):
                        raise ValueError("Measured threshold differs from requested parameters")
                    with self.lock:
                        record.update(status="Verified", result=measured)
                except Exception as exc:
                    with self.lock:
                        record.update(status="Cancelled" if isinstance(exc, Cancelled) else "Timed out" if isinstance(exc, TimeoutError) else "Failed",
                                      error=str(exc)[:2000])
                    if demo:
                        demo.emit("Execution unverified", reason=str(exc)[:500])
                finally:
                    if demo:
                        demo.stop()
                    if packet:
                        packet.stop(scenario, mode)
                    with self.lock:
                        record.update(elapsed=round(time.monotonic() - started, 2), finished=utc(),
                            capture=packet.metadata if packet else {"status": "Not started"},
                            events=list(demo.events) if demo else [])
                        record["source_hashes"] = {str(p.relative_to(BASE)): hashlib.sha256(p.read_bytes()).hexdigest()
                            for p in sorted((BASE / "treasury").glob("*.py"))}
                    if demo:
                        atomic_json(root / "metadata.json", record)
                    self.publish()
        finally:
            with self.lock:
                self.state.update(active=False, message="Execution finished; inspect measured outcomes")
                if self.port_lease:
                    self.port_lease.close()
                    self.port_lease = None
            self.publish()

    def poll(self):
        request = self.root / "request.json"
        if request.exists():
            try:
                data = json.loads(request.read_text("utf-8"))
                request.unlink()
                if not isinstance(data, dict):
                    raise ValueError("Invalid request")
                action = data.get("action")
                if action == "threshold" and set(data) == {"action", "n", "t", "confirmed"} and data["confirmed"] is True:
                    self.start("threshold", "secure", n=data["n"], t=data["t"])
                elif action == "run" and set(data) == {"action", "scenario", "mode", "capture"}:
                    if data["scenario"] == "threshold":
                        raise ValueError("Use confirmed fresh threshold setup")
                    self.start(data["scenario"], data["mode"], data["capture"])
                elif action == "stop" and set(data) == {"action"}:
                    self.cancel.set()
                elif action == "reset" and set(data) == {"action"}:
                    if self.thread and self.thread.is_alive():
                        raise ValueError("Stop and wait for cleanup before resetting")
                    self.state.update(runs={}, message="Reset view. Previous evidence remains on disk.")
                else:
                    raise ValueError("Unapproved laboratory request")
            except (OSError, ValueError, TypeError) as exc:
                self.state["message"] = str(exc)
        self.publish()

    def close(self):
        self.cancel.set()
        if self.thread:
            self.thread.join(timeout=30)
            if self.thread.is_alive():
                raise RuntimeError("Laboratory cleanup has not completed")
