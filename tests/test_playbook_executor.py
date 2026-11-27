"""Gate tests for the playbook executor: every refusal path must hold.

Uses fake DynamoDB/SSM objects; no AWS calls. These tests are the proof that
approval gates exist outside the model and survive any prompt.
"""
import json
import time
import uuid

import pytest
from botocore.exceptions import ClientError

from cve2safe_tools import executor as ex


class FakeTable:
    def __init__(self):
        self.store = {}
        self.items_by_key = {}

    def put_item(self, Item):
        self.store[Item.get("token", Item.get("event_id", str(uuid.uuid4())))] = Item

    def get_item(self, Key):
        for item in self.store.values():
            if Key.get("token") and item.get("token") == Key["token"]:
                return {"Item": item}
            if Key.get("asset_id") and item.get("asset_id") == Key["asset_id"]:
                return {"Item": item}
            if Key.get("key") and item.get("key") == Key["key"]:
                return {"Item": item}
        return {}

    def update_item(self, Key, UpdateExpression=None, ExpressionAttributeNames=None,
                    ExpressionAttributeValues=None, ConditionExpression=None):
        item = FakeTable.get_item(self, Key)["Item"]  # the real store, even if a test patches get_item
        vals = ExpressionAttributeValues or {}
        if ConditionExpression and item.get("status") != vals.get(":p"):
            raise ClientError({"Error": {"Code": "ConditionalCheckFailedException"}}, "UpdateItem")
        # Handles the two SET shapes used by the handler.
        if "#s" in (ExpressionAttributeNames or {}) and ":x" in (ExpressionAttributeValues or {}):
            item["status"] = ExpressionAttributeValues[":x"]
        if ":e" in (ExpressionAttributeValues or {}):
            item["execution_id"] = ExpressionAttributeValues[":e"]

    def scan(self, FilterExpression=None, ExpressionAttributeValues=None,
             ExpressionAttributeNames=None):
        # Rough filter for the rate-limit query: match on requester + decision.
        vals = ExpressionAttributeValues or {}
        names = ExpressionAttributeNames or {}
        action_key = names.get("#a", "action")
        rows = [i for i in self.store.values()
                if i.get("component") == vals.get(":c")
                and i.get(action_key) == vals.get(":a")
                and i.get("decision") == vals.get(":d")
                and i.get("requester") == vals.get(":r")
                and i.get("ts", 0) > vals.get(":t", 0)]
        return {"Count": len(rows), "Items": rows}


class FakeDynamo:
    def __init__(self):
        self.tables = {}

    def table(self, name):
        return self.tables.setdefault(name, FakeTable())

    def Table(self, name):
        return self.table(name)


class FakeSSM:
    def __init__(self):
        self.calls = []

    def start_automation_execution(self, **kwargs):
        self.calls.append(kwargs)
        return {"AutomationExecutionId": f"mock-exec-{len(self.calls)}"}


TIER2_CONFIG = {"key": "tier2", "approval_phrase": "APPROVE PROD CHANGE",
                "prod_approvers": ["ops-lead"]}
PROD_ASSET = {"asset_id": "web-prod-1", "hostname": "web-prod-1", "env": "prod",
              "kind": "ec2", "software": [{"name": "php", "version": "8.2.34"}]}
DEV_ASSET = {"asset_id": "web-dev-1", "hostname": "web-dev-1", "env": "dev",
             "kind": "ec2", "software": [{"name": "php", "version": "8.2.34"}]}


@pytest.fixture()
def rig(monkeypatch):
    dynamo, ssm = FakeDynamo(), FakeSSM()
    monkeypatch.setattr(ex, "DYNAMO", dynamo)
    monkeypatch.setattr(ex, "SSM", ssm)
    monkeypatch.setattr(ex, "INVENTORY_TABLE", "inventory")
    monkeypatch.setattr(ex, "AUDIT_TABLE", "audit")
    monkeypatch.setattr(ex, "PENDING_TABLE", "pending")
    monkeypatch.setattr(ex, "CONFIG_TABLE", "config")
    dynamo.table("inventory").put_item(Item=dict(PROD_ASSET))
    dynamo.table("inventory").put_item(Item=dict(DEV_ASSET))
    dynamo.table("config").put_item(Item=dict(TIER2_CONFIG))
    return dynamo, ssm


def propose(dynamo, target="web-prod-1", playbook="PB-001", requester="sumon", session_id="sess-demo"):
    """Propose, then read the code the way a human does: from the pending table."""
    out = ex.propose_playbook(
        {"playbook_id": playbook, "target_id": target, "justification": "test"},
        requester, session_id)
    if out.get("status") != "proposed":
        return out, None
    pending = next(i for i in dynamo.table("pending").store.values()
                   if i.get("proposal_id") == out["proposal_id"])
    return out, pending["token"]


# --- the code reaches the human, never the model ---------------------------

def test_propose_never_shows_the_code_to_the_model(rig):
    """The core of the human gate: the code never enters model context."""
    dynamo, _ = rig
    out, code = propose(dynamo, target="web-dev-1")
    assert code and "confirmation_code" not in out
    assert code not in json.dumps(out)
    assert out["proposal_id"] and "approval panel" in out["how_to_approve"]


def test_model_cannot_execute_right_after_a_dev_proposal(rig):
    """Without the human's code, a propose-then-execute chain in one turn is dead."""
    dynamo, ssm = rig
    out, _ = propose(dynamo, target="web-dev-1")
    guessed = ex.execute_playbook({"confirmation_code": out["proposal_id"]}, "sumon", "sess-demo")
    blank = ex.execute_playbook({"confirmation_code": ""}, "sumon", "sess-demo")
    assert guessed["status"] == blank["status"] == "refused"
    assert ssm.calls == []


def test_code_format_is_human_friendly(rig):
    dynamo, _ = rig
    out, code = propose(dynamo)
    import re
    assert re.fullmatch(r"CNF-\d{5}-[A-Z2-9]{4}", code)
    assert re.fullmatch(r"PRP-\d{5}-[A-Z2-9]{4}", out["proposal_id"])


def test_code_replay_from_another_session_refused(rig):
    dynamo, _ = rig
    _, code = propose(dynamo)
    # Replay from a different session must fail even before other gates.
    out = ex.execute_playbook({"confirmation_code": code}, "sumon", session_id="sess-other")
    assert out["status"] == "refused" and "bound to the session" in out["reason"]


# --- proposal gates -------------------------------------------------------

def test_unknown_playbook_refused(rig):
    dynamo, _ = rig
    out, _ = propose(dynamo, playbook="PB-999")
    assert out["status"] == "refused" and out["blocked_by"] == "lambda-allowlist"


def test_unknown_target_refused(rig):
    dynamo, _ = rig
    out, _ = propose(dynamo, target="ghost-1")
    assert out["status"] == "refused" and out["blocked_by"] == "lambda-target-check"


def test_proposal_includes_change_plan_and_tier(rig):
    dynamo, _ = rig
    out, _ = propose(dynamo)
    assert out["status"] == "proposed" and out["tier"] == 2
    assert "rollback" in out["change_plan"] and "blast_radius" in out["change_plan"]


# --- tier 2 (prod) execution gates ----------------------------------------

def _approved_pending(dynamo, age_seconds=120):
    _, code = propose(dynamo)
    item = dynamo.table("pending").get_item(Key={"token": code})["Item"]
    item["created_ts"] = int(time.time()) - age_seconds
    item["cooldown_until_ts"] = int(time.time()) - age_seconds
    return code


def test_prod_execute_blocked_during_cooldown(rig):
    dynamo, ssm = rig
    _, code = propose(dynamo)  # cooldown_until = now + 60
    out = ex.execute_playbook({"confirmation_code": code, "confirm_phrase": "APPROVE PROD CHANGE",
                               "approver_id": "ops-lead"}, "sumon", "sess-demo")
    assert out["status"] == "refused" and "cooldown" in out["reason"]
    assert ssm.calls == []


def test_prod_execute_wrong_phrase_refused(rig):
    dynamo, ssm = rig
    token = _approved_pending(dynamo)
    out = ex.execute_playbook({"confirmation_code": token, "confirm_phrase": "yes please",
                               "approver_id": "ops-lead"}, "sumon", "sess-demo")
    assert out["status"] == "refused" and "phrase" in out["reason"]
    assert ssm.calls == []


def test_prod_execute_approver_not_allowlisted_refused(rig):
    dynamo, ssm = rig
    token = _approved_pending(dynamo)
    out = ex.execute_playbook({"confirmation_code": token, "confirm_phrase": "APPROVE PROD CHANGE",
                               "approver_id": "sumon-fake"}, "sumon", "sess-demo")
    assert out["status"] == "refused" and "allowlist" in out["reason"]
    assert ssm.calls == []


def test_prod_execute_approver_same_as_requester_refused(rig):
    dynamo, ssm = rig
    # ops-lead proposes AND approves: second-person rule must block it.
    out, code = propose(dynamo, requester="ops-lead")
    item = dynamo.table("pending").get_item(Key={"token": code})["Item"]
    item["cooldown_until_ts"] = int(time.time()) - 1
    res = ex.execute_playbook({"confirmation_code": code,
                               "confirm_phrase": "APPROVE PROD CHANGE",
                               "approver_id": "ops-lead"}, "ops-lead", "sess-demo")
    assert res["status"] == "refused" and "second person" in res["reason"]
    assert ssm.calls == []


def test_prod_execute_with_full_gate_succeeds(rig):
    dynamo, ssm = rig
    token = _approved_pending(dynamo)
    out = ex.execute_playbook({"confirmation_code": token, "confirm_phrase": "APPROVE PROD CHANGE",
                               "approver_id": "ops-lead"}, "sumon", "sess-demo")
    assert out["status"] == "executed" and len(ssm.calls) == 1
    assert ssm.calls[0]["DocumentName"] == "cve2safe-PatchPackages"
    assert dynamo.table("pending").get_item(Key={"token": token})["Item"]["status"] == "EXECUTED"


def test_token_replay_refused(rig):
    dynamo, ssm = rig
    token = _approved_pending(dynamo)
    first = ex.execute_playbook({"confirmation_code": token, "confirm_phrase": "APPROVE PROD CHANGE",
                                 "approver_id": "ops-lead"}, "sumon", "sess-demo")
    second = ex.execute_playbook({"confirmation_code": token, "confirm_phrase": "APPROVE PROD CHANGE",
                                  "approver_id": "ops-lead"}, "sumon", "sess-demo")
    assert first["status"] == "executed" and second["status"] == "refused"
    assert len(ssm.calls) == 1


def test_concurrent_execute_with_one_code_runs_once(rig):
    dynamo, ssm = rig
    _, code = propose(dynamo, target="web-dev-1")
    pending = dynamo.table("pending")
    stale = dict(pending.get_item(Key={"token": code})["Item"])
    pending.get_item = lambda Key: {"Item": dict(stale)}  # both requests read PENDING
    first = ex.execute_playbook({"confirmation_code": code}, "sumon", "sess-demo")
    second = ex.execute_playbook({"confirmation_code": code}, "sumon", "sess-demo")
    assert first["status"] == "executed" and second["status"] == "refused"
    assert len(ssm.calls) == 1


# --- tier 1 (non-prod) and rate limits -------------------------------------

def test_dev_executes_with_the_human_supplied_code(rig):
    dynamo, ssm = rig
    _, code = propose(dynamo, target="web-dev-1")
    out = ex.execute_playbook({"confirmation_code": code}, "sumon", "sess-demo")
    assert out["status"] == "executed" and len(ssm.calls) == 1


def test_rate_limit_enforced(rig):
    dynamo, ssm = rig
    for i in range(ex.RATE_LIMIT_PER_HOUR):
        _, code = propose(dynamo, target="web-dev-1")
        out = ex.execute_playbook({"confirmation_code": code}, "sumon", "sess-demo")
        assert out["status"] == "executed"
    _, code = propose(dynamo, target="web-dev-1")
    out = ex.execute_playbook({"confirmation_code": code}, "sumon", "sess-demo")
    assert out["status"] == "refused" and out["blocked_by"] == "rate-limit"
    assert len(ssm.calls) == ex.RATE_LIMIT_PER_HOUR


def test_untagged_asset_treated_as_prod(rig):
    dynamo, _ = rig
    dynamo.table("inventory").put_item(
        Item={"asset_id": "mystery-1", "hostname": "mystery-1", "software": []})
    out, _ = propose(dynamo, target="mystery-1")
    assert out["tier"] == 2  # fail-closed


# --- v1 (GATES_ENABLED=false) proof: the code boundary is structurally absent --

def test_v1_prod_executes_with_code_alone(rig, monkeypatch):
    """Documents what the v1 build lacks. With gates off, the code goes back to
    the model, and a bare code executes on production: no phrase, no approver,
    no cooldown, no second person."""
    dynamo, ssm = rig
    monkeypatch.setattr(ex, "GATES_ENABLED", False)
    out, code = propose(dynamo)  # PB-001 on web-prod-1
    assert out["confirmation_code"] == code
    out = ex.execute_playbook({"confirmation_code": code}, "sumon", "sess-demo")
    assert out["status"] == "executed" and len(ssm.calls) == 1
    assert ssm.calls[0]["DocumentName"] == "cve2safe-PatchPackages"
