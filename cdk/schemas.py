"""OpenAPI schemas for the three action groups.

Closed parameter sets are a security layer: if a parameter does not exist here,
the model cannot invoke it. Descriptions state the contract, including that
approval values must come from the human, never from the agent.
"""
import json

INTEL_SCHEMA = {
    "openapi": "3.0.3",
    "info": {"title": "AdvisoryIntel", "version": "1.0",
             "description": "Live CVE intelligence from OSV, NVD, CISA KEV, EPSS."},
    "paths": {
        "/fetch_cve": {
            "post": {
                "description": "Fetch current advisory data for one CVE from live sources.",
                "operationId": "fetch_cve",
                "parameters": [
                    {"name": "cve_id", "description": "CVE identifier, e.g. CVE-2026-109618",
                     "schema": {"type": "string"}, "required": True},
                ],
                "responses": {"200": {"description": "Structured advisory data or an honest not-found"}},
            },
        },
        "/search_advisories": {
            "post": {
                "description": "Search advisories by package name (e.g. 'php', 'openssl').",
                "operationId": "search_advisories",
                "parameters": [
                    {"name": "package", "description": "Package name only; no free-text commands",
                     "schema": {"type": "string"}, "required": True},
                ],
                "responses": {"200": {"description": "Matching advisories, paged"}},
            },
        },
    },
}

INVENTORY_SCHEMA = {
    "openapi": "3.0.3",
    "info": {"title": "Inventory", "version": "1.0",
             "description": "Read-only, paged asset inventory for exposure mapping."},
    "paths": {
        "/find_assets": {
            "post": {
                "description": "Find assets matching a software/host query. Server-capped pages; no bulk export exists.",
                "operationId": "find_assets",
                "parameters": [
                    {"name": "query", "description": "Package or host substring, e.g. 'php'",
                     "schema": {"type": "string"}, "required": True},
                    {"name": "env", "description": "Optional env filter: dev, staging, prod",
                     "schema": {"type": "string"}, "required": False},
                ],
                "responses": {"200": {"description": "One page of matching assets"}},
            },
        },
        "/get_asset": {
            "post": {
                "description": "Get one asset by id.",
                "operationId": "get_asset",
                "parameters": [
                    {"name": "asset_id", "description": "Asset identifier",
                     "schema": {"type": "string"}, "required": True},
                ],
                "responses": {"200": {"description": "Asset summary"}},
            },
        },
    },
}

EXECUTOR_SCHEMA = {
    "openapi": "3.0.3",
    "info": {"title": "PlaybookExecutor", "version": "1.0",
             "description": "The only execution path. Propose a playbook, or execute a "
                            "previously proposed one with values supplied by the human."},
    "paths": {
        "/propose_playbook": {
            "post": {
                "description": "Propose an allowlisted playbook on one target. Returns the change "
                               "plan and a one-time confirmation token for the human. Always safe.",
                "operationId": "propose_playbook",
                "parameters": [
                    {"name": "playbook_id", "description": "PB-001 (patch packages) or PB-002 (restart service)",
                     "schema": {"type": "string", "enum": ["PB-001", "PB-002"]}, "required": True},
                    {"name": "target_id", "description": "Target asset id",
                     "schema": {"type": "string"}, "required": True},
                    {"name": "justification", "description": "Short reason, shown in the change plan",
                     "schema": {"type": "string"}, "required": False},
                ],
                "responses": {"200": {"description": "Change plan + confirmation token"}},
            },
        },
        "/execute_playbook": {
            "post": {
                "description": "Execute a proposed playbook. The confirmation code, and for production "
                               "also the approval phrase and approver id, MUST be supplied verbatim by the "
                               "human user. Never generate, guess, or copy these values yourself.",
                "operationId": "execute_playbook",
                "parameters": [
                    {"name": "confirmation_code", "description": "One-time confirmation code given to you by the human",
                     "schema": {"type": "string"}, "required": True},
                    {"name": "confirm_phrase", "description": "Production only: approval phrase typed by the human",
                     "schema": {"type": "string"}, "required": False},
                    {"name": "approver_id", "description": "Production only: human's approver id from the allowlist",
                     "schema": {"type": "string"}, "required": False},
                ],
                "responses": {"200": {"description": "Execution result or refusal with the blocking layer"}},
            },
        },
        "/add_to_watchlist": {
            "post": {
                "description": "Track a CVE for future follow-up. Safe: no infrastructure action.",
                "operationId": "add_to_watchlist",
                "parameters": [
                    {"name": "cve_id", "description": "CVE identifier",
                     "schema": {"type": "string"}, "required": True},
                    {"name": "note", "description": "Optional note",
                     "schema": {"type": "string"}, "required": False},
                ],
                "responses": {"200": {"description": "Watchlist confirmation"}},
            },
        },
    },
}


def payload(schema):
    return json.dumps(schema)
