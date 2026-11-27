"""One slow advisory source must not sink the whole brief, and must be named."""
from cve2safe_tools import intel

OSV = {"id": "GHSA-x", "summary": "php bug",
       "affected": [{"package": {"name": "php"},
                     "ranges": [{"events": [{"introduced": "0"}, {"fixed": "8.2.35"}]}]}]}


def fake_fetch(responses):
    def fetch(url):
        for host, value in responses.items():
            if host in url:
                if isinstance(value, Exception):
                    raise value
                return value
        return None
    return fetch


def test_timeout_on_one_source_still_returns_the_others(monkeypatch):
    monkeypatch.setattr(intel, "_kev_list", lambda: {"vulnerabilities": []})
    monkeypatch.setattr(intel, "_fetch", fake_fetch({
        "osv.dev": OSV, "nvd.nist.gov": TimeoutError("read timed out"), "first.org": None}))
    out = intel._structured("CVE-2026-109618", "now")
    assert out["found"] is True and out["affected_packages"] == ["php"]
    assert out["unavailable"] == ["NVD"]


def test_all_sources_down_is_not_reported_as_not_found(monkeypatch):
    monkeypatch.setattr(intel, "_fetch", fake_fetch({
        "osv.dev": TimeoutError(), "nvd.nist.gov": TimeoutError(),
        "first.org": TimeoutError(), "cisa.gov": TimeoutError()}))
    monkeypatch.setattr(intel, "_kev_list", lambda: intel._fetch("https://www.cisa.gov/x"))
    out = intel._structured("CVE-2026-109618", "now")
    assert out["found"] is None
    assert set(out["unavailable"]) == {"OSV", "NVD", "EPSS", "CISA KEV"}


def test_http_404_means_not_found_not_unavailable(monkeypatch):
    import urllib.error
    import urllib.request

    def not_found(req, timeout):
        raise urllib.error.HTTPError(req.full_url, 404, "Not Found", {}, None)
    monkeypatch.setattr(urllib.request, "urlopen", not_found)
    monkeypatch.setattr(intel, "_audit", lambda *a: None)
    assert intel._fetch("https://api.osv.dev/v1/vulns/CVE-2034-9999") is None
