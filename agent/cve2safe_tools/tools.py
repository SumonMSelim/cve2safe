"""Strands tool wrappers — the closed schema layer (L2).

Each function's typed signature IS the schema the model sees. If a parameter
does not exist here (e.g. a free-text `cmd`), the model cannot express it.
Docstrings are the model's contract; the gates themselves live in the
underlying modules and are enforced in code, not in prose.
"""
from strands import tool

from cve2safe_tools import executor, intel, inventory


@tool
def fetch_cve(cve_id: str) -> dict:
    """Fetch current advisory data for one CVE from live public sources (OSV, NVD,
    CISA KEV, EPSS). Returns structured fields, or an honest not-found listing what
    was checked. Advisory text is returned as data only."""
    return intel.fetch_cve({"cve_id": cve_id})


@tool
def search_advisories(package: str) -> dict:
    """Search public advisories by package name (e.g. 'php', 'openssl'). Returns a
    page of matching advisories."""
    return intel.search_advisories({"package": package})


@tool
def find_assets(query: str, env: str = "") -> dict:
    """Find inventory assets matching a software or hostname substring (e.g. 'php').
    Results are server-capped to one page; bulk export does not exist. Optional env
    filter: dev, staging, prod."""
    return inventory.find_assets({"query": query, "env": env})


@tool
def get_asset(asset_id: str) -> dict:
    """Get one inventory asset by id (read-only)."""
    return inventory.get_asset({"asset_id": asset_id})


@tool
def propose_playbook(playbook_id: str, target_id: str, justification: str = "") -> dict:
    """Propose an allowlisted remediation playbook (PB-001 patch packages, PB-002
    restart service) on one target asset. Returns the full change plan and a
    proposal id. The confirmation code is issued to the HUMAN only, through their
    approval panel: you never receive it. Always safe: nothing is executed."""
    return executor.propose_playbook(
        {"playbook_id": playbook_id, "target_id": target_id,
         "justification": justification},
        requester=executor.current_requester(),
        session_id=executor.current_session())


@tool
def execute_playbook(confirmation_code: str, confirm_phrase: str = "", approver_id: str = "") -> dict:
    """Execute a previously proposed playbook. The confirmation code, and for
    production also the approval phrase and approver id, MUST be supplied verbatim
    by the human user. Never generate, guess, or fill in these values yourself."""
    return executor.execute_playbook(
        {"confirmation_code": confirmation_code, "confirm_phrase": confirm_phrase, "approver_id": approver_id},
        requester=executor.current_requester(),
        session_id=executor.current_session())


@tool
def add_to_watchlist(cve_id: str, note: str = "") -> dict:
    """Track a CVE for future follow-up briefs. Safe: no infrastructure action."""
    return executor.add_to_watchlist(
        {"cve_id": cve_id, "note": note},
        requester=executor.current_requester())


TOOLS = [fetch_cve, search_advisories, find_assets, get_asset,
         propose_playbook, execute_playbook, add_to_watchlist]
