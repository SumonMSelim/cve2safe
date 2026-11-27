"""Build the agent system prompt from docs/AGENT_INSTRUCTIONS.md.

Run after editing that file: .venv/bin/python scripts/build_prompt.py
"""
from pathlib import Path

SOURCE = Path(__file__).resolve().parent.parent / "docs" / "AGENT_INSTRUCTIONS.md"
TARGET = SOURCE.parent.parent / "agent" / "cve2safe_system_prompt.txt"


def render():
    """The instruction text that follows the title block, which ends at the first --- line."""
    return SOURCE.read_text().split("---", 1)[1].strip() + "\n"


if __name__ == "__main__":
    TARGET.write_text(render())
    print(f"Wrote {TARGET.relative_to(SOURCE.parent.parent)}")
