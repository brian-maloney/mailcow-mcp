import pytest

from mailcow_mcp.redirects import RedirectPattern, parse_redirect_uri

README_PATTERNS = ["https://claude.ai/api/mcp/auth_callback", "http://127.0.0.1:*", "http://localhost:*"]


def allowed(uri: str, patterns=README_PATTERNS) -> bool:
    target = parse_redirect_uri(uri)
    return target is not None and any(RedirectPattern.parse(p).matches(target) for p in patterns)


@pytest.mark.parametrize(
    "uri",
    [
        "https://claude.ai/api/mcp/auth_callback",
        "https://CLAUDE.ai/api/mcp/auth_callback",
        "https://claude.ai:443/api/mcp/auth_callback",
        "http://127.0.0.1:33418/callback",
        "http://127.0.0.1/callback",
        "http://localhost:6274/oauth/callback?x=1",
    ],
)
def test_allowed(uri):
    assert allowed(uri)


@pytest.mark.parametrize(
    "uri",
    [
        # user info: browsers send the code to the host after the @
        "http://localhost:1@attacker.example/cb",
        "http://localhost@attacker.example/cb",
        "http://user:pw@localhost:1/cb",
        "https://claude.ai@attacker.example/api/mcp/auth_callback",
        # parser differentials
        "http://localhost:1\\@attacker.example/cb",
        "http://attacker.example\\@localhost:1/cb",
        "http://localhost:1 @attacker.example/cb",
        "http://localhost:1%40attacker.example/cb",
        "http://localhost:1#@attacker.example/cb",
        # near misses
        "http://localhost.attacker.example:1/cb",
        "http://127.0.0.1.attacker.example/cb",
        "https://claude.ai/api/mcp/auth_callback/../evil",
        "https://claude.ai.attacker.example/api/mcp/auth_callback",
        "https://claude.ai:8443/api/mcp/auth_callback",
        "http://claude.ai/api/mcp/auth_callback",
        "https://localhost:1/cb",
        "javascript://localhost:1/%0aalert(1)",
    ],
)
def test_refused(uri):
    assert not allowed(uri)


def test_refused_without_allowlist_too():
    assert parse_redirect_uri("http://localhost:1@attacker.example/cb") is None
    assert parse_redirect_uri("data:text/html,x") is None
    assert parse_redirect_uri("https:/no-host") is None
    assert parse_redirect_uri("com.example.app:/oauth") is not None  # native app scheme


def test_pattern_features():
    assert allowed("https://a.b.example.com/cb", ["https://*.example.com/cb"])
    assert not allowed("https://example.com/cb", ["https://*.example.com/cb"])
    assert not allowed("https://evilexample.com/cb", ["https://*.example.com/cb"])
    assert allowed("http://[::1]:5000/cb", ["http://[::1]:*"])
    assert allowed("https://claude.ai/api/mcp/x", ["https://claude.ai/api/mcp/*"])
    assert allowed("com.example.app:/oauth", ["com.example.app:/oauth"])
    assert parse_redirect_uri("http://localhost:8080/cb").display == "localhost:8080"
    assert parse_redirect_uri("https://claude.ai:443/cb").display == "claude.ai"


@pytest.mark.parametrize("pattern", ["http://user@localhost:*", "http://localhost:*x", "https:///cb", "file:///x"])
def test_bad_patterns(pattern):
    with pytest.raises(ValueError):
        RedirectPattern.parse(pattern)
