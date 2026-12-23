"""The PostgreSQL job runs every PostgreSQL-only test, by name, and shows it."""
import re
from pathlib import Path

import pytest

from stapel_auth.tests.conftest import POSTGRES_ONLY_REASON

HERE = Path(__file__).parent
WORKFLOW = HERE.parent / ".github" / "workflows" / "ci.yml"

pytestmark = pytest.mark.skipif(not WORKFLOW.exists(), reason="needs the repository checkout")


def _command():
    [line] = [
        line for line in WORKFLOW.read_text().splitlines()
        if "pytest" in line and "test_contact_lock_pg" in line
    ]
    return line


def test_every_postgres_only_file_is_on_the_jobs_list():
    marked = {
        path.stem for path in HERE.glob("test_*.py")
        if re.search(rf"reason=.*{POSTGRES_ONLY_REASON}", path.read_text())
    }
    assert "test_contact_lock_pg" in marked
    listed = set(re.findall(r"stapel_auth\.tests\.(test_\w+)", _command()))
    assert not marked - listed


def test_the_job_prints_test_names():
    """``-q`` in ``addopts`` cancels one ``-v``."""
    command = _command()
    assert '-o addopts=' in command and " -v" in command and " -q" not in command
    assert "--import-mode=importlib" in command
