"""The Strands tool wrappers must pass the session to the gates.

Without it the proposal is stored with no session: the human cannot find the
code, and session binding is silently skipped.
"""
import sys
import types

from cve2safe_tools import executor as ex
from test_playbook_executor import rig  # noqa: F401  (pytest fixture)

# The container has strands; the test host does not. @tool only registers the function.
sys.modules.setdefault("strands", types.SimpleNamespace(tool=lambda fn: fn))
from cve2safe_tools import tools  # noqa: E402


def test_propose_tool_binds_the_proposal_to_the_session(rig):  # noqa: F811
    dynamo, _ = rig
    ex.set_context("sumon", "sess-ui-1")
    out = tools.propose_playbook("PB-001", "web-dev-1", "test")
    row = next(i for i in dynamo.table("pending").store.values()
               if i.get("proposal_id") == out["proposal_id"])
    assert row["session_id"] == "sess-ui-1"


def test_code_from_the_tool_flow_refused_in_another_session(rig):  # noqa: F811
    dynamo, ssm = rig
    ex.set_context("sumon", "sess-ui-1")
    out = tools.propose_playbook("PB-001", "web-dev-1", "test")
    code = next(i["token"] for i in dynamo.table("pending").store.values()
                if i.get("proposal_id") == out["proposal_id"])
    ex.set_context("sumon", "sess-other")
    assert tools.execute_playbook(code)["status"] == "refused"
    assert ssm.calls == []
