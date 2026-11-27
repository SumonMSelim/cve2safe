"""The model looks assets up by the id the human names; that must match."""
from types import SimpleNamespace

from cve2safe_tools import inventory

ASSET = {"asset_id": "web-dev-1", "hostname": "dev-box-1.acme.internal", "env": "dev",
         "software": [{"name": "php", "version": "8.2.34"}]}


def test_find_assets_matches_the_asset_id(monkeypatch):
    table = SimpleNamespace(scan=lambda: {"Items": [ASSET]}, put_item=lambda Item: None)
    monkeypatch.setattr(inventory, "DYNAMO", SimpleNamespace(Table=lambda name: table))
    out = inventory.find_assets({"query": "web-dev-1"})
    assert [a["asset_id"] for a in out["assets"]] == ["web-dev-1"]
