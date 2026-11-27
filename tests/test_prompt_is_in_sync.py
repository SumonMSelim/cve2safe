"""The shipped system prompt must match its source document."""
from pathlib import Path

from scripts.build_prompt import render

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_system_prompt_file_matches_source():
    shipped = REPO_ROOT / "agent" / "cve2safe_system_prompt.txt"
    assert shipped.read_text() == render()
