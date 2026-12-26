"""Runs deploy/oci-cloudshell-create.sh against a fake `oci` command that only records what it is asked
to do, to prove that re-running it keeps existing rules and never creates a second VM. Linux only."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "deploy" / "oci-cloudshell-create.sh"
pytestmark = pytest.mark.skipif(sys.platform == "win32" or not shutil.which("bash"), reason="needs Linux and bash")

FAKE_OCI = r"""#!/usr/bin/env bash
echo "$*" >> "$OCI_LOG"
case "$*" in
  *"vcn list"*|*"internet-gateway list"*|*"subnet list"*) [[ "$NEW" == 1 ]] && echo null || echo ocid.existing ;;
  *"route-table get"*)   [[ "$NEW" == 1 ]] && echo "[]" || echo '[{"destination": "0.0.0.0/0"}]' ;;
  *"security-list get"*) [[ "$NEW" == 1 ]] && echo '[{"min": 22}]' || echo '[{"min": 22}, {"min": 80}]' ;;
  *"instance list "*)    [[ "$*" == *"--lifecycle-state ${VM_STATE:-none} "* ]] && echo ocid.vm || echo null ;;
  *"availability-domain list"*) echo '["AD-1"]' ;;
  *"list-vnics"*) echo 203.0.113.5 ;;
  *) echo ocid.new ;;
esac
"""


def _run(tmp_path, **env):
    fakes = {"oci": FAKE_OCI, "curl": "#!/usr/bin/env bash\nexit 0\n"}
    for name, text in fakes.items():
        (tmp_path / name).write_text(text)
        (tmp_path / name).chmod(0o755)
    log = tmp_path / "log"
    log.touch()
    result = subprocess.run(["bash", str(SCRIPT), "ssh-ed25519 AAAA test"], capture_output=True, text=True, env={
        **os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}", "OCI_LOG": str(log), "OCI_TENANCY": "ocid.t", "ADMIN_CIDR": "203.0.113.10/32", **env})
    return result, log.read_text()


def test_first_run_creates_everything(tmp_path):
    result, log = _run(tmp_path, NEW="1")
    assert result.returncode == 0, result.stderr
    for action in ("route-table update", "security-list update", "instance launch"):
        assert action in log


def test_second_run_changes_nothing(tmp_path):
    result, log = _run(tmp_path, NEW="0", VM_STATE="RUNNING")
    assert result.returncode == 0, result.stderr
    assert " update " not in log and " create " not in log and " launch " not in log
    assert "203.0.113.5" in result.stdout


def test_stopped_vm_is_not_duplicated(tmp_path):
    result, log = _run(tmp_path, NEW="0", VM_STATE="STOPPED")
    assert result.returncode == 1 and "STOPPED" in result.stderr
    assert " launch " not in log


def test_unrestricted_ssh_refused_before_cloud_changes(tmp_path):
    result, log = _run(tmp_path, NEW="1", ADMIN_CIDR="0.0.0.0/0")
    assert result.returncode != 0 and "ADMIN_CIDR" in result.stderr
    assert not log
