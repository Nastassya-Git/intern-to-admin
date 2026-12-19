"""Tests the analyser and the fix, using the sample account files."""
from pathlib import Path

from analyze import analyze
from fix import clean

HERE = Path(__file__).parent.parent


def risky_users(policies_file):
    return {name for name, is_admin, paths in analyze(policies_file)
            if not is_admin and paths}


def test_intern_and_developer_can_escalate():
    risky = risky_users("policies.json")
    assert "intern" in risky
    assert "developer" in risky


def test_viewer_is_safe():
    assert "viewer" not in risky_users("policies.json")


def test_admin_is_not_flagged_as_escalation():
    # admin already has full rights, so it should not count as "can escalate"
    assert "admin" not in risky_users("policies.json")


def test_fix_removes_all_paths():
    clean()
    assert risky_users("policies_fixed.json") == set()
