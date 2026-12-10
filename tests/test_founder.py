"""Founder certificate expiry option and the implemented weakness list."""
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from treasury.config import APPLICATION_WEAKNESSES, CERTIFICATE_EXPIRY, WEAKNESS_NAMES
from treasury.identity import load_identity

PROJECT = Path(__file__).resolve().parents[1]


def cli(root, module, *args):
    env = dict(os.environ, TREASURY_LOG_DIR=str(root / "logs"))
    return subprocess.run([sys.executable, "-m", "treasury." + module, *args, "--data-dir", str(root / "data")],
                          cwd=PROJECT, env=env, capture_output=True, text=True, timeout=30)


@pytest.fixture
def published(tmp_path):
    for args in (("server", "--init-identity"), ("member", "--name", "M1", "--init-identity")):
        assert cli(tmp_path, *args).returncode == 0
    return tmp_path


def certificate(root, name):
    return json.loads((root / "data" / "public" / f"{name}.cert.json").read_text("utf-8"))


def test_founder_expires_option_sets_every_certificate(published):
    result = cli(published, "founder", "--n", "1", "--t", "1", "--expires", "2027-06-30")
    assert result.returncode == 0, result.stderr
    assert certificate(published, "server")["expires"] == "2027-06-30"
    assert certificate(published, "M1")["expires"] == "2027-06-30"
    assert load_identity("M1", published / "data").certificate["expires"] == "2027-06-30"
    assert "issued certificate name=M1 group=" in (published / "logs" / "founder.log").read_text("utf-8")
    assert "expires=2027-06-30" in (published / "logs" / "founder.log").read_text("utf-8")


def test_founder_default_expiry(published):
    assert cli(published, "founder", "--n", "1", "--t", "1").returncode == 0
    assert CERTIFICATE_EXPIRY == "2026-12-31"
    assert certificate(published, "M1")["expires"] == CERTIFICATE_EXPIRY


@pytest.mark.parametrize("value,reason", [("2027-6-30", "YYYY-MM-DD"), ("2027-02-30", "YYYY-MM-DD"),
                                          ("2020-01-01", "already past")])
def test_founder_refuses_bad_expiry_before_writing(published, value, reason):
    result = cli(published, "founder", "--n", "1", "--t", "1", "--expires", value)
    assert result.returncode == 2
    assert reason in result.stderr
    assert not (published / "data" / "public" / "M1.cert.json").exists()


def test_weakness_names_are_exactly_the_implemented_flags():
    assert WEAKNESS_NAMES == set(APPLICATION_WEAKNESSES)
