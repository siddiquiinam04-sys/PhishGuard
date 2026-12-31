import urlhaus
class FakeResponse:
    status_code = 200
    def raise_for_status(self): pass
    def json(self): return {"query_status":"ok","threat":"malware_download","url_status":"online"}
def test_urlhaus_not_configured(monkeypatch):
    monkeypatch.delenv("URLHAUS_AUTH_KEY", raising=False)
    assert urlhaus.check_urlhaus("https://example.com/")["status"] == "not_configured"
def test_urlhaus_listed(monkeypatch):
    monkeypatch.setenv("URLHAUS_AUTH_KEY","test-key")
    monkeypatch.setattr(urlhaus.requests,"post",lambda *a,**k:FakeResponse())
    r=urlhaus.check_urlhaus("https://example.com/bad")
    assert r["status"]=="success" and r["listed"] is True
def test_urlhaus_no_results(monkeypatch):
    class Empty(FakeResponse):
        def json(self): return {"query_status":"no_results"}
    monkeypatch.setenv("URLHAUS_AUTH_KEY","test-key")
    monkeypatch.setattr(urlhaus.requests,"post",lambda *a,**k:Empty())
    r=urlhaus.check_urlhaus("https://example.com/")
    assert r["status"]=="success" and r["listed"] is False
