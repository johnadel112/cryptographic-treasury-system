"""Public laboratory files only. No crypto clients, identities or private stores."""
from collections import deque
from datetime import datetime, timezone
import io
import json
import os
from pathlib import Path
import re
import secrets
import zipfile

from treasury.attack_catalog import ROLES, validate_selection, validate_threshold


def read_status(root):
    try:
        return json.loads((Path(root) / "status.json").read_text("utf-8"))
    except (OSError, ValueError):
        return {"active": False, "runs": {}, "message": "Waiting for laboratory supervisor"}


def submit(root, action, scenario=None, mode=None, capture=False, *, n=5, t=3, confirmed=False):
    root = Path(root)
    if action not in ("run", "stop", "reset", "threshold"):
        raise ValueError("Unapproved control")
    data = {"action": action}
    if action == "threshold":
        validate_threshold(n, t)
        if confirmed is not True:
            raise ValueError("Confirm fresh isolated setup first")
        data.update(n=n, t=t, confirmed=True)
    if action == "run":
        if scenario == "threshold":
            raise ValueError("Use confirmed fresh threshold setup")
        validate_selection(scenario, mode)
        if type(capture) is not bool:
            raise ValueError("capture must be boolean")
        data.update(scenario=scenario, mode=mode, capture=capture)
    # Hard-link publication is atomic and exclusive: no reader sees partial JSON,
    # and competing browser tabs cannot overwrite a pending request.
    temporary = root / ("request-" + secrets.token_hex(8) + ".tmp")
    try:
        temporary.write_text(json.dumps(data), encoding="utf-8")
        os.link(temporary, root / "request.json")
    except FileExistsError as exc:
        raise ValueError("A control request is pending; wait for the next refresh") from exc
    finally:
        temporary.unlink(missing_ok=True)


def run_root(root, run_id):
    if not isinstance(run_id, str) or not re.fullmatch(r"(?:A1|A5|A7|A3|replay|transport|threshold)-(?:weak|secure)-[0-9a-f]{16}", run_id):
        raise ValueError("Invalid run identifier")
    if (Path(root) / "runs").is_symlink():
        raise ValueError("Invalid evidence location")
    parent = (Path(root) / "runs").resolve()
    result = parent / run_id
    if result.is_symlink() or result.resolve().parent != parent:
        raise ValueError("Invalid evidence location")
    return result


class LogTail:
    """Incremental bounded binary reads, with partial lines retained across polls."""
    def __init__(self):
        self.offset = 0
        self.pending = b""
        self.lines = deque(maxlen=160)

    def read(self, path):
        try:
            if path.is_symlink():
                raise ValueError("Symlink logs are not permitted")
            size = path.stat().st_size
            if size < self.offset:
                self.offset = 0
                self.pending = b""
                self.lines.clear()
            with path.open("rb") as stream:
                stream.seek(self.offset)
                data = stream.read(65536)
                self.offset = stream.tell()
            pieces = (self.pending + data).split(b"\n")
            self.pending = pieces.pop()[-4096:]
            for line in pieces:
                # Public transcripts are abbreviated in the UI; keys/shares never logged by these programs.
                text = line.decode("utf-8", errors="replace")[:4096]
                self.lines.append(re.sub(r"(?<![A-Za-z0-9])[a-f0-9]{32,}(?![A-Za-z0-9])", lambda m: m[0][:8] + "...", text))
        except FileNotFoundError:
            pass
        return "\n".join(self.lines)


def events(root, run_id):
    path = run_root(root, run_id) / "events.jsonl"
    if path.is_symlink():
        raise ValueError("Invalid event location")
    if not path.exists():
        return []
    with path.open("rb") as stream:
        size = path.stat().st_size
        stream.seek(max(0, size - 131072))
        lines = stream.read(131072).splitlines()
    result = []
    for line in lines[-250:]:
        try:
            result.append(json.loads(line))
        except ValueError:
            pass  # concurrent final line may still be incomplete
    return result


def export_evidence(root, run_id):
    folder = run_root(root, run_id)
    if (folder / "metadata.json").is_symlink() or (folder / "logs").is_symlink():
        raise ValueError("Invalid evidence location")
    metadata = json.loads((folder / "metadata.json").read_text("utf-8"))
    if metadata["status"] in ("Running", "Queued"):
        raise ValueError("Wait for process cleanup before export")
    # Explicit paths only: never recurse into data/, or include CLI stdout/proofs.
    files = [folder / name for name in ("metadata.json", "result.json", "events.jsonl", "traffic.pcapng")]
    files += [folder / "logs" / (role + ".log") for role in ROLES]
    memory = io.BytesIO()
    with zipfile.ZipFile(memory, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for path in files:
            if path.is_file() and not path.is_symlink() and path.stat().st_size <= 20_000_000:
                archive.write(path, str(path.relative_to(folder)))
    return memory.getvalue()


def publish_progress(root, name, snapshot, method):
    """Called ONLY by the owning member after an authenticated overview response."""
    if name not in ("M1", "M2", "M3", "M4", "M5"):
        raise ValueError("Invalid publishing member")
    fields = ("id", "kind", "state", "ballot_count", "contribution_count", "contributors", "total", "approved")
    public = {"member": name, "updated": datetime.now(timezone.utc).isoformat(), "login": method,
              "generation": os.environ.get("TREASURY_LAB_GENERATION", "data"),
              "operations": [{k: op[k] for k in fields if k in op} for op in snapshot["operations"][-100:]]}
    folder = Path(root) / "public-progress"
    folder.mkdir(parents=True, exist_ok=True)
    temporary = folder / (name + "-" + secrets.token_hex(6) + ".tmp")
    try:
        temporary.write_text(json.dumps(public), encoding="utf-8")
        os.replace(temporary, folder / (name + ".json"))
    finally:
        temporary.unlink(missing_ok=True)


def progress_reports(root):
    reports = []
    try:
        generation = json.loads((Path(root) / "active-data.json").read_text("utf-8"))["data"]
    except FileNotFoundError:
        generation = "data"
    except (OSError, ValueError, KeyError):
        return []
    for name in ("M1", "M2", "M3", "M4", "M5"):
        try:
            value = json.loads((Path(root) / "public-progress" / (name + ".json")).read_text("utf-8"))
            if value.get("generation", "data") != generation:
                continue
            age = (datetime.now(timezone.utc) - datetime.fromisoformat(value["updated"])).total_seconds()
            reports.append(dict(value, stale=age > 20))
        except (OSError, ValueError, KeyError):
            pass
    return reports
