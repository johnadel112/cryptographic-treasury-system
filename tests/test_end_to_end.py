"""Independent CLI processes; controller reads results only, never owner secrets."""
import json
import os
from pathlib import Path
import subprocess
import sys
import socket
import pytest


@pytest.mark.parametrize("scenario,args", [
    ("secure",[]),("vault",[]),("vault",["--n","4","--t","2"]),
    ("vault",["--n","5","--t","4"]),("vote",[]),
    ("A1",[]),("A5",[]),("A7",[]),("replay",[]),("certs",[])])
def test_actual_cli_workflows(tmp_path,scenario,args):
    root=tmp_path/"run"
    with socket.socket() as a, socket.socket() as b:
        a.bind(("127.0.0.1", 0)); b.bind(("127.0.0.1", 0))
        args = [*args, "--server-port", str(a.getsockname()[1]), "--mallory-port", str(b.getsockname()[1])]
    result=subprocess.run([sys.executable,"-m","treasury.demo",scenario,"--run-dir",str(root),*args],
                          cwd=Path(__file__).resolve().parents[1],capture_output=True,text=True,timeout=240)
    assert result.returncode==0,result.stdout+result.stderr
    outcome=json.loads((root/"result.json").read_text())
    assert outcome["scenario"]==scenario
    assert (root/"logs"/"founder.log").exists()
    assert (root/"logs"/"server.log").exists()
    # Only per-member processes may create/read their own login secret/share.
    server=(root/"data"/"server")
    assert not (server/"share.json").exists()
    assert not (server/"login.secret").exists()


def test_certs_demo_refuses_each_bad_certificate_and_keeps_setup(tmp_path):
    root=tmp_path/"run"
    with socket.socket() as a, socket.socket() as b:
        a.bind(("127.0.0.1", 0)); b.bind(("127.0.0.1", 0))
        ports = ["--server-port", str(a.getsockname()[1]), "--mallory-port", str(b.getsockname()[1])]
    result=subprocess.run([sys.executable,"-m","treasury.demo","certs","--run-dir",str(root),*ports],
                          cwd=Path(__file__).resolve().parents[1],capture_output=True,text=True,timeout=240)
    assert result.returncode==0,result.stdout+result.stderr
    server_log=(root/"logs"/"server.log").read_text("utf-8")
    assert "certificate verification OK peer=M1" in server_log
    for reason in ("certificate founder signature invalid", "certificate GROUP mismatch",
                   "certificate identity is not a configured member"):
        assert any("certificate verification FAILED" in line and reason in line
                   for line in server_log.splitlines()), reason
    assert (root/"logs"/"mallory.log").read_text("utf-8").count("bad-cert server REFUSED") == 3
    # Bad certificates live in a temporary directory, never beside the founder's files.
    names = sorted(p.name for p in (root/"data"/"public").iterdir())
    assert names == sorted(["founder.pub", "server.pub", "server.cert.json", "setup.json", "vault_public.json",
                            *[f"M{i}{suffix}" for i in range(1, 6) for suffix in (".pub", ".cert.json")]])
