"""Test help (release 1.0): the lists of weak Debian keys do not come with the tool (they are made from GPL packages). For the tests a small list
of our own stands in: tests/data/weaklists has the text form of Debian's lists, holds our own test keys only (lab/make_weak_samples.sh), and
is turned into the tool's form by the same lab scripts a user runs."""
import contextlib
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest import mock

from forensicsre.engines.scan import weakkeys, weaktls

ROOT = Path(__file__).resolve().parent.parent
TEXT = ROOT / "tests" / "data" / "weaklists"


def build(folder: Path) -> tuple:
    ssh, tls = Path(folder) / "ssh.bin", Path(folder) / "tls.bin"
    for script, source, out in (("make_weak_keys.py", TEXT / "ssh", ssh), ("make_weak_tls.py", TEXT, tls)):
        subprocess.run([sys.executable, str(ROOT / "lab" / script), str(source), str(out)], check=True, capture_output=True)
    return ssh, tls


@contextlib.contextmanager
def installed():
    with tempfile.TemporaryDirectory() as box:
        ssh, tls = build(Path(box))
        with mock.patch.object(weakkeys, "DATA", ssh), mock.patch.object(weaktls, "DATA", tls):
            yield


@contextlib.contextmanager
def missing():
    with tempfile.TemporaryDirectory() as box:
        with mock.patch.object(weakkeys, "DATA", Path(box) / "none.bin"), mock.patch.object(weaktls, "DATA", Path(box) / "none.bin"):
            yield
