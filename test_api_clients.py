import virustotal
import safe_browsing


class FakeResponse:
    status_code = 200

    def raise_for_status(self):
        pass

    def json(self):
        return {"data": {"attributes": {
            "last_analysis_stats": {"malicious": 2, "suspicious": 1, "harmless": 40, "undetected": 5},
            "last_analysis_date": 1700000000,
        }}}


def test_virustotal_url_and_domain_endpoints(monkeypatch):
    calls = []
    monkeypatch.setenv("VT_API_KEY", "test-key")
    monkeypatch.setattr(virustotal.requests, "get", lambda url, **kwargs: (calls.append(url) or FakeResponse()))
    url_result = virustotal.check_url("https://example.com/login")
    domain_result = virustotal.check_domain("example.com")
    assert url_result["status"] == "success"
    assert domain_result["status"] == "success"
    assert "/urls/" in calls[0]
    assert calls[1].endswith("/domains/example.com")
    assert url_result["stats"]["malicious"] == 2


def test_safe_browsing_positive_match(monkeypatch):
    class SafeResponse(FakeResponse):
        def json(self):
            return {"matches": [{"threatType": "SOCIAL_ENGINEERING", "platformType": "ANY_PLATFORM", "threatEntryType": "URL"}]}
    monkeypatch.setenv("GOOGLE_SAFE_BROWSING_API_KEY", "test-key")
    monkeypatch.setattr(safe_browsing.requests, "post", lambda *args, **kwargs: SafeResponse())
    result = safe_browsing.check_safe_browsing("https://example.com/")
    assert result["status"] == "success"
    assert result["matched"] is True
