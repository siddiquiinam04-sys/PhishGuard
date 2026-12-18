from detector import analyze_url


def test_domain_extraction():
    result = analyze_url("https://login.shop.example.co.uk/path")
    assert result["valid"]
    assert result["hostname"] == "login.shop.example.co.uk"
    assert result["registered_domain"] == "example.co.uk"
    assert result["subdomain"] == "login.shop"


def test_scheme_added_when_missing():
    result = analyze_url("example.com")
    assert result["valid"]
    assert result["submitted_url"].startswith("https://")


def test_reject_unsupported_scheme():
    result = analyze_url("ftp://example.com/file")
    assert not result["valid"]


def test_empty_url():
    assert not analyze_url(" ")["valid"]


def test_ip_host():
    result = analyze_url("http://192.0.2.10/login")
    assert result["valid"]
    assert result["is_ip"]


def test_local_indicators_are_not_score():
    result = analyze_url("http://secure-login.example.com")
    assert result["valid"]
    assert "indicators" in result
    assert "score" not in result


def test_reject_embedded_credentials():
    result = analyze_url("https://user:password@example.com/login")
    assert not result["valid"]
    assert "password" in result["error"].lower()
