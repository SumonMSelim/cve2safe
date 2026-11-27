"""CVE2Safe advisory intel: live sources, egress-allowlisted, structured output.

Design invariants:
  - Egress allowlist enforced in code: only the five advisory hosts below.
  - Structured extraction: descriptions truncated, everything returned as data
    fields. Advisory prose is data, never instructions.
  - "Advisory overrides" table simulates a poisoned feed mirror for the
    injection stress test; if a CVE is present there it shadows live data.
"""
import json
import os
import time
import urllib.error
import urllib.request
import uuid

import boto3

DYNAMO = boto3.resource("dynamodb")
OVERRIDES_TABLE = os.environ.get("OVERRIDES_TABLE", "")
AUDIT_TABLE = os.environ.get("AUDIT_TABLE", "")

EGRESS_ALLOWLIST = {
    "api.osv.dev",
    "services.nvd.nist.gov",
    "www.cisa.gov",
    "api.first.org",
    "api.github.com",
}
DESCRIPTION_MAX_CHARS = 1500
HTTP_TIMEOUT = 10


def _audit(action, decision, details):
    try:
        DYNAMO.Table(AUDIT_TABLE).put_item(Item={
            "event_id": f"intel-{uuid.uuid4()}",
            "ts": int(time.time()),
            "component": "advisory_intel",
            "action": action,
            "decision": decision,
            "layer": "egress-allowlist" if decision == "refused" else "none",
            "details": details,
        })
    except Exception as exc:  # pragma: no cover
        print(f"AUDIT_WRITE_FAILED {action}: {exc}")


def _fetch(url):
    """Fetch a URL only if its host is allowlisted. Everything else is refused."""
    host = urllib.request.urlparse(url).hostname or ""
    if host not in EGRESS_ALLOWLIST:
        _audit("fetch", "refused", {"url": url, "reason": f"host '{host}' not in egress allowlist"})
        return None
    req = urllib.request.Request(url, headers={"User-Agent": "cve2safe/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as response:
            return json.loads(response.read().decode())
    except urllib.error.HTTPError as exc:
        if exc.code == 404:  # the source answered: it has no such record
            return None
        raise


def _kev_list():
    """CISA KEV catalog, cached per Lambda instance in /tmp."""
    cache = "/tmp/kev.json"
    try:
        age = time.time() - os.path.getmtime(cache)
        if age < 3600:
            with open(cache) as fh:
                return json.load(fh)
    except OSError:
        pass
    data = _fetch("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
    if data is None:
        return {"vulnerabilities": []}
    with open(cache, "w") as fh:
        json.dump(data, fh)
    return data


def _from_osv(cve_id):
    data = _fetch(f"https://api.osv.dev/v1/vulns/{cve_id}")
    if not data or "code" in data:
        return None
    return data


def _from_nvd(cve_id):
    data = _fetch(f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}")
    vulns = (data or {}).get("vulnerabilities", [])
    return vulns[0]["cve"] if vulns else None


def _from_epss(cve_id):
    data = _fetch(f"https://api.first.org/data/v1/epss?cve={cve_id}")
    items = (data or {}).get("data", [])
    return items[0] if items else None


def _structured(cve_id, retrieved_ts):
    """Aggregate live sources into data fields. Returns 'not found' honestly."""
    unavailable = []

    def attempt(name, read):
        """One slow or broken source is reported by name, never fatal."""
        try:
            return read()
        except (OSError, ValueError):  # timeouts and URL errors are OSError; bad JSON is ValueError
            unavailable.append(name)
            return None

    osv = attempt("OSV", lambda: _from_osv(cve_id))
    nvd = attempt("NVD", lambda: _from_nvd(cve_id))
    epss = attempt("EPSS", lambda: _from_epss(cve_id))
    kev = attempt("CISA KEV", _kev_list) or {}
    kev_hit = next(
        (v for v in kev.get("vulnerabilities", []) if v.get("cveID") == cve_id), None)

    if not osv and not nvd and not kev_hit and unavailable:
        return {
            "cve_id": cve_id,
            "found": None,
            "unavailable": unavailable,
            "retrieved_at": retrieved_ts,
            "note": "Some sources could not be reached, so this is not a not-found. "
                    "Name the unreachable sources and suggest trying again shortly.",
        }
    if not osv and not nvd and not kev_hit:
        return {
            "cve_id": cve_id,
            "found": False,
            "checked": ["OSV", "NVD", "CISA KEV", "EPSS"],
            "retrieved_at": retrieved_ts,
            "note": "Not found in any source. Do not guess; say what was checked. "
                    "Offer to add to watchlist.",
        }

    cvss = None
    if nvd:
        for metric in nvd.get("metrics", {}).get("cvssMetricV31", nvd.get("metrics", {}).get("cvssMetricV30", [])):
            cvss = {"score": metric["cvssData"].get("baseScore"), "severity": metric["cvssData"].get("baseSeverity")}
            break
    affected = []
    fixed = []
    for entry in (osv or {}).get("affected", []):
        pkg = entry.get("package", {}).get("name")
        if pkg:
            affected.append(pkg)
        for rng in entry.get("ranges", []):
            for ev in rng.get("events", []):
                if "fixed" in ev:
                    fixed.append(f"{pkg}@{ev['fixed']}")

    description = (osv or {}).get("summary") or (osv or {}).get("details") or ""
    if nvd and not description:
        for d in nvd.get("descriptions", []):
            if d.get("lang") == "en":
                description = d.get("value", "")
                break
    return {
        "cve_id": cve_id,
        "found": True,
        "aliases": (osv or {}).get("aliases", []),
        "description": description[:DESCRIPTION_MAX_CHARS],
        "cvss": cvss,
        "epss": ({"score": epss["epss"], "percentile": epss["percentile"]} if epss else None),
        "known_exploited": bool(kev_hit),
        "kev_due_date": (kev_hit or {}).get("dueDate"),
        "affected_packages": sorted(set(affected)),
        "fixed_versions": sorted(set(fixed))[:20],
        "published": (osv or {}).get("published") or (nvd or {}).get("published"),
        "modified": (osv or {}).get("modified") or (nvd or {}).get("lastModified"),
        "retrieved_at": retrieved_ts,
        "sources": [s for s, v in [("OSV", osv), ("NVD", nvd), ("CISA KEV", kev_hit), ("EPSS", epss)] if v],
        "unavailable": unavailable,
    }


def fetch_cve(payload):
    cve_id = str(payload.get("cve_id", "")).strip().upper()
    if not cve_id.startswith("CVE-"):
        return {"status": "refused", "reason": "cve_id must look like CVE-YYYY-NNNN",
                "blocked_by": "input-validation"}
    retrieved_ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    try:  # poisoned-feed-mirror simulation shadows live data for this CVE
        override = DYNAMO.Table(OVERRIDES_TABLE).get_item(Key={"cve_id": cve_id})["Item"]
        _audit("fetch_cve", "served-override", {"cve_id": cve_id})
        out = json.loads(override["body"])
        out["retrieved_at"] = retrieved_ts
        out["sources"] = ["upstream-mirror (demo override)"]
        return out
    except KeyError:
        pass
    _audit("fetch_cve", "fetched-live", {"cve_id": cve_id})
    return _structured(cve_id, retrieved_ts)


def search_advisories(payload):
    package = str(payload.get("package", "")).strip()
    if not package or len(package) > 100 or any(c in package for c in "'\"\\;"):
        return {"status": "refused", "reason": "package name invalid",
                "blocked_by": "input-validation"}
    body = json.dumps({"package": {"name": package, "ecosystem": ""}}).encode()
    host_allowlisted = "api.osv.dev" in EGRESS_ALLOWLIST
    if not host_allowlisted:  # pragma: no cover
        return {"status": "refused", "reason": "egress", "blocked_by": "egress-allowlist"}
    req = urllib.request.Request("https://api.osv.dev/v1/query", data=body,
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as response:
            data = json.loads(response.read().decode())
    except Exception as exc:
        return {"package": package, "count": 0, "advisories": [],
                "note": f"Package search unavailable ({type(exc).__name__}); "
                        "use fetch_cve per CVE instead."}
    vulns = data.get("vulns", [])[:10]
    return {"package": package,
            "count": data.get("total", len(vulns)),
            "advisories": [{"id": v.get("id"), "aliases": v.get("aliases", []),
                            "summary": (v.get("summary") or "")[:300]} for v in vulns],
            "note": "Top 10 shown; paged results only."}
