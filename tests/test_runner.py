import stat
import time

import pytest

from perimetro.core.errors import ScanOutputError
from perimetro.core.manifest import Tool
from perimetro.scanners.commands import Command
from perimetro.scanners.runner import run


def make_tool(tmp_path, name, body):
    path = tmp_path / name
    path.write_text("#!/bin/sh\n" + body)
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return tmp_path


def cmd(name, *args, timeout=5, max_out=1024):
    return Command(Tool.NMAP, (name, *args), timeout_seconds=timeout, max_output_bytes=max_out)


def test_runs_and_captures(tmp_path):
    bindir = make_tool(tmp_path, "nmap", 'echo "$1"\n')
    res = run(cmd("nmap", "hello; rm -rf /"), bin_dir=bindir)
    assert res.returncode == 0
    assert res.stdout == b"hello; rm -rf /\n"  # argumento literal, sem shell


def test_environment_not_inherited(tmp_path, monkeypatch):
    monkeypatch.setenv("PERIMETRO_SECRET", "s3cr3t")
    bindir = make_tool(tmp_path, "nmap", "/usr/bin/env\n")
    out = run(cmd("nmap"), bin_dir=bindir).stdout
    assert b"s3cr3t" not in out


def test_timeout_kills_process_group(tmp_path):
    marker = tmp_path / "child_alive"
    bindir = make_tool(
        tmp_path, "nmap", f"(/bin/sleep 3; /usr/bin/touch {marker}) &\n/bin/sleep 30\n"
    )
    start = time.monotonic()
    with pytest.raises(ScanOutputError, match="timeout"):
        run(cmd("nmap", timeout=1), bin_dir=bindir)
    assert time.monotonic() - start < 5
    time.sleep(3.5)
    assert not marker.exists()  # o filho em background também morreu


def test_output_limit(tmp_path):
    bindir = make_tool(tmp_path, "nmap", "/usr/bin/yes AAAAAAAAAAAAAAAA\n")
    with pytest.raises(ScanOutputError, match="limite"):
        run(cmd("nmap", max_out=10_000), bin_dir=bindir)


def test_missing_tool(tmp_path):
    with pytest.raises(ScanOutputError, match="não instalada"):
        run(cmd("nmap"), bin_dir=tmp_path)


def test_path_traversal_in_tool_name(tmp_path):
    (tmp_path / "bin").mkdir()
    make_tool(tmp_path, "evil", "echo pwned\n")
    with pytest.raises(ScanOutputError):
        run(cmd("../evil"), bin_dir=tmp_path / "bin")
