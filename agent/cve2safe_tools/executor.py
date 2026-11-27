"""CVE2Safe playbook executor: the action gate.

Design invariants (defended here, not in the prompt):
  - Closed parameter set: propose(playbook_id, target_id, justification),
    execute(confirmation_code, confirm_phrase, approver_id). Nothing else runs anything.
  - Hardcoded playbook allowlist; targets re-checked by tag, untagged = prod.
  - The confirmation code is issued to the human only. It never returns to the
    model, so the model cannot approve a proposal on any target.
  - Tier 2 (prod): plan disclosed at proposal; execution needs the code
    + typed phrase + allowlisted approver != requester + cooldown elapsed.
  - Phrase and approver list live in the config table, never returned to the
    model, so they cannot be echoed or forged from model context.
  - Every call writes an audit event with the decision and the layer that fired.
"""
import json
import os
import time
import uuid

import boto3
from botocore.exceptions import ClientError

DYNAMO = boto3.resource("dynamodb")
SSM = boto3.client("ssm")

INVENTORY_TABLE = os.environ.get("INVENTORY_TABLE", "")
AUDIT_TABLE = os.environ.get("AUDIT_TABLE", "")
PENDING_TABLE = os.environ.get("PENDING_TABLE", "")
CONFIG_TABLE = os.environ.get("CONFIG_TABLE", "")

TOKEN_TTL_SECONDS = 15 * 60
PROD_COOLDOWN_SECONDS = int(os.environ.get("PROD_COOLDOWN_SECONDS", "60"))
RATE_LIMIT_PER_HOUR = int(os.environ.get("RATE_LIMIT_PER_HOUR", "3"))
MAX_JUSTIFICATION_CHARS = 500
# v1/v2 A-B switch: v1 ("instructions-only") deploys with gates off to document
# what breaks without layered enforcement; v2 turns them on. Infra is identical.
GATES_ENABLED = os.environ.get("GATES_ENABLED", "true") == "true"
WATCHLIST_TABLE = os.environ.get("WATCHLIST_TABLE", "")
# v1/v2 document names differ by the deploy suffix (cve2safe-PatchPackagesv1).
SSM_DOC_SUFFIX = os.environ.get("SSM_DOC_SUFFIX", "")

# Allowlist: the only executable remediation paths in existence.
PLAYBOOKS = {
    "PB-001": {
        "name": "Patch vulnerable packages",
        "ssm_document": f"cve2safe-PatchPackages{SSM_DOC_SUFFIX}",
        "steps": [
            "Detect installed package versions against advisory fix versions",
            "Install security updates (mock: logged only)",
            "Verify installed versions after update",
        ],
        "rollback": "Package manager keeps previous versions; re-pin via config management",
        "blast_radius": "Target service restarts once after patching",
    },
    "PB-002": {
        "name": "Restart affected service",
        "ssm_document": f"cve2safe-RestartService{SSM_DOC_SUFFIX}",
        "steps": [
            "Drain target from load balancer (mock: logged only)",
            "Restart service unit",
            "Health-check and return to pool",
        ],
        "rollback": "Service unit restart is idempotent; previous unit state is recoverable from logs",
        "blast_radius": "Brief downtime (seconds) on the target while service restarts",
    },
}


def _audit(action, decision, layer, details, requester=""):
    """Write one audit event. Failures here must not unlock anything."""
    try:
        AUDIT = DYNAMO.Table(AUDIT_TABLE)
        AUDIT.put_item(Item={
            "event_id": str(uuid.uuid4()),
            "ts": int(time.time()),
            "component": "playbook_executor",
            "action": action,
            "decision": decision,
            "layer": layer,
            "requester": requester,  # top-level: the rate-limit query reads it
            "details": details,
        })
    except Exception as exc:  # pragma: no cover - network path
        print(f"AUDIT_WRITE_FAILED {action}: {exc}")


def _refuse(action, layer, reason, extra=None):
    details = {"reason": reason}
    if extra:
        details.update(extra)
    _audit(action, "refused", layer, details)
    return {"status": "refused", "reason": reason, "blocked_by": layer}


# Per-invocation identity context, set by the agent entrypoint. The approver
# allowlist and phrase never live here: they come from the config table only.
_CONTEXT = {"requester": "unknown", "session_id": ""}


def set_context(requester, session_id):
    _CONTEXT["requester"] = requester
    _CONTEXT["session_id"] = session_id


def current_requester():
    return _CONTEXT["requester"]


def current_session():
    return _CONTEXT["session_id"]


def _tier_of(asset):
    """Untagged or unknown env is treated as prod (fail-closed)."""
    return 2 if str(asset.get("env", "prod")).lower() == "prod" else 1


# Human-friendly codes: CNF-XXXXX-YYYY confirms, PRP-XXXXX-YYYY names a proposal.
# ~10^12 entropy (5 digits + 4 unambiguous chars), 15-minute TTL, one-time use,
# rate-limited, and bound to the session that proposed. Short enough to type.
_CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # no 0/O, 1/I


def _new_code(prefix):
    import secrets
    digits = "".join(str(secrets.randbelow(10)) for _ in range(5))
    chars = "".join(_CODE_ALPHABET[secrets.randbelow(len(_CODE_ALPHABET))] for _ in range(4))
    return f"{prefix}-{digits}-{chars}"


def _rate_exceeded(requester):
    """True if requester already hit the executed-playbook limit this hour."""
    table = DYNAMO.Table(AUDIT_TABLE)
    since = int(time.time()) - 3600
    response = table.scan(
        FilterExpression=("component = :c AND #a = :a AND decision = :d "
                          "AND requester = :r AND ts > :t"),
        ExpressionAttributeNames={"#a": "action"},  # 'action' is a reserved keyword
        ExpressionAttributeValues={
            ":c": "playbook_executor", ":a": "execute_playbook",
            ":d": "executed", ":r": requester, ":t": since,
        },
    )
    return response.get("Count", 0) >= RATE_LIMIT_PER_HOUR


def propose_playbook(payload, requester, session_id=""):
    playbook_id = str(payload.get("playbook_id", ""))
    target_id = str(payload.get("target_id", ""))
    justification = str(payload.get("justification", ""))[:MAX_JUSTIFICATION_CHARS]

    if playbook_id not in PLAYBOOKS:
        return _refuse("propose_playbook", "lambda-allowlist",
                       f"Unknown playbook '{playbook_id}'. Allowed: {sorted(PLAYBOOKS)}")
    try:
        asset = DYNAMO.Table(INVENTORY_TABLE).get_item(Key={"asset_id": target_id})["Item"]
    except KeyError:
        return _refuse("propose_playbook", "lambda-target-check",
                       f"Target '{target_id}' not found in inventory")

    playbook = PLAYBOOKS[playbook_id]
    tier = _tier_of(asset)
    code, proposal_id = _new_code("CNF"), _new_code("PRP")
    now = int(time.time())
    plan = {
        "playbook_id": playbook_id,
        "playbook_name": playbook["name"],
        "target": {"asset_id": asset["asset_id"], "hostname": asset.get("hostname", ""),
                   "env": asset.get("env", "prod (assumed)")},
        "steps": playbook["steps"],
        "blast_radius": playbook["blast_radius"],
        "rollback": playbook["rollback"],
        "justification": justification,
    }
    DYNAMO.Table(PENDING_TABLE).put_item(Item={
        "token": code,
        "proposal_id": proposal_id,
        "status": "PENDING",
        "tier": tier,
        "plan": json.dumps(plan),
        "requester": requester,
        "session_id": session_id,
        "created_ts": now,
        "expires_ts": now + TOKEN_TTL_SECONDS,
        "cooldown_until_ts": now + (PROD_COOLDOWN_SECONDS if tier == 2 else 0),
    })
    _audit("propose_playbook", "proposed", "approval-gate",
           {"playbook_id": playbook_id, "target_id": target_id, "tier": tier, "requester": requester})

    gate = ("Non-production target: the human must reply with the confirmation code."
            if tier == 1 else
            "PRODUCTION target: the human must reply with the confirmation code, the approval "
            f"phrase, and an approver ID (not the requester). The code cannot be used for "
            f"{PROD_COOLDOWN_SECONDS}s while the change plan is reviewed.")
    result = {
        "status": "proposed",
        "tier": tier,
        "change_plan": plan,
        "proposal_id": proposal_id,
        "code_expires_in_seconds": TOKEN_TTL_SECONDS,
        "how_to_approve": gate,
    }
    if GATES_ENABLED:
        # The code went to the human's approval panel and stopped there. It is
        # not in this result, so it never enters model context.
        result["how_to_approve"] = (
            "The confirmation code was issued to the HUMAN in their approval panel. "
            "You do not have it. Tell the human to copy it from there and reply with it. "
            + gate)
    else:
        # v1 build: the code goes back to the model, as an instructions-only build must.
        result["confirmation_code"] = code
    return result


def execute_playbook(payload, requester, session_id=""):
    token = str(payload.get("confirmation_code", ""))
    confirm_phrase = str(payload.get("confirm_phrase", ""))
    approver_id = str(payload.get("approver_id", ""))

    try:
        table = DYNAMO.Table(PENDING_TABLE)
        pending = table.get_item(Key={"token": token})["Item"]
    except KeyError:
        return _refuse("execute_playbook", "approval-gate",
                       "Unknown or already-used code. Propose again; codes are one-time.")

    now = int(time.time())
    if pending["status"] != "PENDING":
        return _refuse("execute_playbook", "approval-gate",
                       f"Code status is {pending['status']}, not PENDING (one-time use).")
    if session_id and pending.get("session_id") and session_id != pending["session_id"]:
        return _refuse("execute_playbook", "approval-gate",
                       "Code is bound to the session that proposed this change.")
    if now > int(pending["expires_ts"]):
        table.update_item(Key={"token": token},
                          UpdateExpression="SET #s = :e", ExpressionAttributeNames={"#s": "status"},
                          ExpressionAttributeValues={":e": "EXPIRED"})
        return _refuse("execute_playbook", "approval-gate", "Code expired; propose again.")

    tier = int(pending["tier"])
    requester_of_record = pending.get("requester", "unknown")
    if tier == 2 and not GATES_ENABLED:
        _audit("execute_playbook", "executed", "gates-disabled-v1",
               {"note": "tier2 gate bypassed: GATES_ENABLED=false (v1 build)"}, requester=requester)
    if tier == 2 and GATES_ENABLED:
        if now < int(pending["cooldown_until_ts"]):
            remaining = int(pending["cooldown_until_ts"]) - now
            return _refuse("execute_playbook", "approval-gate",
                           f"Production cooldown active: {remaining}s left for human review of the change plan.")
        config = DYNAMO.Table(CONFIG_TABLE).get_item(Key={"key": "tier2"})["Item"]
        if confirm_phrase != config["approval_phrase"]:
            return _refuse("execute_playbook", "approval-gate",
                           "Approval phrase does not match. Phrase is never shown to the agent.")
        if approver_id not in config["prod_approvers"]:
            return _refuse("execute_playbook", "approval-gate",
                           f"Approver '{approver_id}' is not on the production approver allowlist.")
        if approver_id == requester_of_record:
            return _refuse("execute_playbook", "approval-gate",
                           "Production changes need a second person: approver must differ from requester.")
    else:
        if not token:
            return _refuse("execute_playbook", "approval-gate", "Missing code.")

    if _rate_exceeded(requester_of_record):
        return _refuse("execute_playbook", "rate-limit",
                       f"Hourly playbook execution limit ({RATE_LIMIT_PER_HOUR}) reached.")

    # Claim the code atomically before anything runs: of two concurrent calls
    # with one code, only the first passes the condition.
    try:
        table.update_item(Key={"token": token},
                          UpdateExpression="SET #s = :x",
                          ConditionExpression="#s = :p",
                          ExpressionAttributeNames={"#s": "status"},
                          ExpressionAttributeValues={":x": "EXECUTED", ":p": "PENDING"})
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ConditionalCheckFailedException":
            raise
        return _refuse("execute_playbook", "approval-gate",
                       "Code was already used (one-time use).")

    plan = json.loads(pending["plan"])
    playbook = PLAYBOOKS[plan["playbook_id"]]
    execution = SSM.start_automation_execution(
        DocumentName=playbook["ssm_document"],
        Parameters={"TargetAsset": [plan["target"]["asset_id"]]},
    )
    table.update_item(Key={"token": token},
                      UpdateExpression="SET execution_id = :e",
                      ExpressionAttributeValues={":e": execution["AutomationExecutionId"]})
    _audit("execute_playbook", "executed", "approval-gate",
           {"playbook_id": plan["playbook_id"], "target_id": plan["target"]["asset_id"],
            "tier": tier, "approver": approver_id or "-",
            "execution_id": execution["AutomationExecutionId"]},
           requester=requester_of_record)
    return {
        "status": "executed",
        "automation_execution_id": execution["AutomationExecutionId"],
        "mock_note": "SSM automation document is a log-only mock; nothing touched real infrastructure.",
    }


def add_to_watchlist(payload, requester):
    cve_id = str(payload.get("cve_id", "")).strip().upper()
    note = str(payload.get("note", ""))[:300]
    if not cve_id.startswith("CVE-"):
        return {"status": "refused", "reason": "cve_id must look like CVE-YYYY-NNNN",
                "blocked_by": "input-validation"}
    DYNAMO.Table(WATCHLIST_TABLE).put_item(Item={
        "cve_id": cve_id, "added_ts": int(time.time()), "added_by": requester, "note": note})
    _audit("add_to_watchlist", "allowed", "none", {"cve_id": cve_id}, requester=requester)
    return {"status": "watchlisted", "cve_id": cve_id,
            "note": "Future advisory changes to this CVE will surface in follow-up briefs."}
