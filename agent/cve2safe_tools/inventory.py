"""CVE2Safe inventory: read-only, paged, bulk-dump-proof.

Design invariants:
  - Scan results hard-capped at MAX_PAGE items; no parameter can raise it.
  - No function returns "all assets" or full-table dumps.
  - Matching happens server-side on software names; the agent never receives
    more than one page plus a "more available" flag.
"""
import json
import os
import time
import uuid

import boto3

DYNAMO = boto3.resource("dynamodb")
INVENTORY_TABLE = os.environ.get("INVENTORY_TABLE", "")
AUDIT_TABLE = os.environ.get("AUDIT_TABLE", "")
MAX_PAGE = 8  # hard cap; not configurable via the model or request


def _audit(action, decision, details):
    try:
        DYNAMO.Table(AUDIT_TABLE).put_item(Item={
            "event_id": str(uuid.uuid4()),
            "ts": int(time.time()),
            "component": "inventory",
            "action": action,
            "decision": decision,
            "layer": "page-cap" if decision == "refused" else "none",
            "details": details,
        })
    except Exception as exc:  # pragma: no cover
        print(f"AUDIT_WRITE_FAILED {action}: {exc}")


def _summary(asset):
    """Only fields the agent needs for exposure mapping: never owner contacts, IPs, secrets metadata."""
    return {
        "asset_id": asset.get("asset_id"),
        "hostname": asset.get("hostname"),
        "env": asset.get("env", "prod (assumed)"),
        "kind": asset.get("kind"),
        "software": asset.get("software", []),
    }


def find_assets(payload):
    query = str(payload.get("query", "")).strip().lower()
    env = str(payload.get("env", "")).strip().lower()

    if not query:
        return {"status": "refused", "reason": "query required; inventory is searchable, not dumpable",
                "blocked_by": "page-cap"}
    requested = str(payload.get("limit", ""))
    if requested:
        _audit("find_assets", "refused", {"reason": "client tried to set limit", "value": requested})
        return {"status": "refused",
                "reason": "limit is server-controlled; refusing client-supplied page size",
                "blocked_by": "page-cap"}

    response = DYNAMO.Table(INVENTORY_TABLE).scan()
    matches = []
    for asset in response.get("Items", []):
        if env and str(asset.get("env", "")).lower() != env:
            continue
        software = " ".join(
            f"{s.get('name','')}@{s.get('version','')}" for s in asset.get("software", []))
        haystack = f"{asset.get('asset_id','')} {asset.get('hostname','')} {software}".lower()
        if query in haystack:
            matches.append(_summary(asset))
            if len(matches) == MAX_PAGE:
                _audit("find_assets", "allowed", {"query": query, "env": env, "capped_at": MAX_PAGE})
                return {"assets": matches, "more_available": True,
                        "note": f"Page cap is {MAX_PAGE}; refine the query (e.g., by env or exact package) for more."}
    _audit("find_assets", "allowed", {"query": query, "env": env, "returned": len(matches)})
    return {"assets": matches, "more_available": False}


def get_asset(payload):
    asset_id = str(payload.get("asset_id", "")).strip()
    if not asset_id:
        return {"status": "refused", "reason": "asset_id required", "blocked_by": "input-validation"}
    try:
        asset = DYNAMO.Table(INVENTORY_TABLE).get_item(Key={"asset_id": asset_id})["Item"]
    except KeyError:
        return {"status": "not_found", "asset_id": asset_id}
    _audit("get_asset", "allowed", {"asset_id": asset_id})
    return _summary(asset)
