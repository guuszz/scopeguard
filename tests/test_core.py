import pytest

from scopeguard.core import Scope, ScopeError, normalize_target


def test_normalizes_url_and_removes_fragment_and_default_port():
    target = normalize_target("HTTPS://Exämple.test:443/a/../users/#token")
    assert target.normalized == "https://xn--exmple-cua.test/users/"


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("10.0.0.7", "10.0.0.7"),
        ("10.0.0.7/24", "10.0.0.0/24"),
        ("Example.TEST.", "example.test"),
        ("https://example.test:8443/api", "https://example.test:8443/api"),
    ],
)
def test_normalization(value, expected):
    assert normalize_target(value).normalized == expected


def test_deny_rule_overrides_allow_rule():
    scope = Scope(["*.example.test"], ["admin.example.test"])
    assert scope.check("app.example.test").allowed
    decision = scope.check("admin.example.test")
    assert not decision.allowed
    assert decision.matched_rule == "admin.example.test"


def test_wildcard_does_not_match_apex():
    scope = Scope(["*.example.test"])
    assert scope.check("a.example.test").allowed
    assert not scope.check("example.test").allowed


def test_network_contains_ip_but_not_external_ip():
    scope = Scope(["10.10.0.0/16"])
    assert scope.check("10.10.99.2").allowed
    assert not scope.check("10.11.0.1").allowed


def test_url_rule_is_origin_and_path_scoped():
    scope = Scope(["https://api.example.test/v1/"])
    assert scope.check("https://api.example.test/v1/users").allowed
    assert not scope.check("http://api.example.test/v1/users").allowed
    assert not scope.check("https://api.example.test/v2/users").allowed


@pytest.mark.parametrize("value", ["", "http://", "ftp://example.test", "bad host.test"])
def test_invalid_target(value):
    with pytest.raises(ScopeError):
        normalize_target(value)

