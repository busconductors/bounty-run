import ipaddress

from runner import cli


def test_domain_is_classified_and_normalized():
    s = cli.classify_target("Example.COM")
    assert (s.kind, s.value, s.network) == ("domain", "example.com", None)


def test_url_form_reduces_to_domain():
    assert cli.classify_target("https://example.com/path").value == "example.com"


def test_bare_ip():
    s = cli.classify_target("10.0.0.5")
    assert s.kind == "ip" and s.value == "10.0.0.5"
    assert ipaddress.ip_address("10.0.0.5") in s.network


def test_cidr_normalized_non_strict():
    s = cli.classify_target("10.0.0.5/24")
    assert s.kind == "cidr" and s.value == "10.0.0.0/24"
    assert s.network.num_addresses == 256


def test_slash32_is_cidr_single_host():
    s = cli.classify_target("10.0.0.5/32")
    assert s.kind == "cidr" and list(s.network.hosts()) == [ipaddress.ip_address("10.0.0.5")]


def test_slash31_expands_to_both_hosts():  # RFC 3021
    s = cli.classify_target("10.0.0.0/31")
    assert [str(h) for h in s.network.hosts()] == ["10.0.0.0", "10.0.0.1"]


def test_ipv6_is_invalid():
    assert cli.classify_target("2001:db8::/32").kind == "invalid"
    assert cli.classify_target("::1").kind == "invalid"


def test_garbage_is_invalid():
    assert cli.classify_target("not a target!!").kind == "invalid"
