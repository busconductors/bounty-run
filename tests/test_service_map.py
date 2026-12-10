import json

from runner import service_map as sm


def svc(ip, port, name="", tunnel="", proto="tcp"):
    return {"ip": ip, "port": port, "proto": proto, "name": name, "tunnel": tunnel}


def test_bucket_by_name():
    assert sm.bucket_for(svc("1.1.1.1", 8080, "http")) == "http"
    assert sm.bucket_for(svc("1.1.1.1", 8443, "https")) == "https"
    assert sm.bucket_for(svc("1.1.1.1", 9000, "ssl/http")) == "https"
    assert sm.bucket_for(svc("1.1.1.1", 9000, "http", tunnel="ssl")) == "https"
    assert sm.bucket_for(svc("1.1.1.1", 445, "microsoft-ds")) == "smb"
    assert sm.bucket_for(svc("1.1.1.1", 389, "ldap")) == "ldap"
    assert sm.bucket_for(svc("1.1.1.1", 2049, "nfs")) == "nfs"
    assert sm.bucket_for(svc("1.1.1.1", 53, "domain")) == "dns"


def test_bucket_falls_back_to_port():
    assert sm.bucket_for(svc("1.1.1.1", 8080)) == "http"
    assert sm.bucket_for(svc("1.1.1.1", 8443)) == "https"
    assert sm.bucket_for(svc("1.1.1.1", 445)) == "smb"
    assert sm.bucket_for(svc("1.1.1.1", 31337)) is None


def test_web_urls_nonstandard_only_and_dedupe():
    s = [svc("1.1.1.1", 80, "http"), svc("1.1.1.1", 443, "https"),
         svc("1.1.1.1", 8080, "http"), svc("1.1.1.1", 8080, "http"),
         svc("1.1.1.1", 8443, "ssl/http"), svc("1.1.1.1", 9000, "http", tunnel="ssl"),
         svc("1.1.1.1", 22, "ssh")]
    assert sm.web_urls(s) == ["http://1.1.1.1:8080/", "https://1.1.1.1:8443/",
                              "https://1.1.1.1:9000/"]


def test_web_urls_default_ports_swapped_schemes_kept():
    s = [svc("1.1.1.1", 80, "http", tunnel="ssl"), svc("1.1.1.1", 443, "http")]
    assert sm.web_urls(s) == ["https://1.1.1.1:80/", "http://1.1.1.1:443/"]


def test_web_urls_scope_guard():
    s = [svc("1.1.1.1", 8080, "http"), svc("2.2.2.2", 8080, "http")]
    assert sm.web_urls(s, allowed=lambda ip: ip == "1.1.1.1") == ["http://1.1.1.1:8080/"]


def test_web_urls_ignores_junk_and_udp():
    s = [{"ip": "", "port": 8080, "name": "http"}, {"ip": "1.1.1.1", "port": "x", "name": "http"},
         svc("1.1.1.1", 8080, "http", proto="udp"), "bad", None]
    assert sm.web_urls(s) == []


def test_checks_for_routing():
    s = [svc("1.1.1.1", 445, "microsoft-ds"), svc("1.1.1.1", 139, "netbios-ssn"),
         svc("1.1.1.2", 389, "ldap"), svc("1.1.1.2", 636, "ldap", tunnel="ssl"),
         svc("1.1.1.3", 53, "domain"), svc("1.1.1.3", 2049, "nfs"),
         svc("1.1.1.3", 8080, "http"), svc("1.1.1.3", 445, "microsoft-ds"),
         svc("1.1.1.1", 445, "microsoft-ds")]
    got = sm.checks_for(s)
    assert got == {
        "smb": [("1.1.1.1", 445), ("1.1.1.1", 139), ("1.1.1.3", 445)],
        "ldap": [("1.1.1.2", 389), ("1.1.1.2", 636)],
        "dns": [("1.1.1.3", 53)],
        "nfs": [("1.1.1.3", 2049)],
    }


def test_checks_for_scope_guard():
    s = [svc("1.1.1.1", 445, "microsoft-ds"), svc("2.2.2.2", 445, "microsoft-ds")]
    assert sm.checks_for(s, allowed=lambda ip: ip == "2.2.2.2") == {"smb": [("2.2.2.2", 445)]}


def test_read_services_tolerant(tmp_path):
    assert sm.read_services(tmp_path) == []
    (tmp_path / "nmap_services.json").write_text("{nope")
    assert sm.read_services(tmp_path) == []
    (tmp_path / "nmap_services.json").write_text(json.dumps({"v": 2, "services": [svc("1.1.1.1", 80)]}))
    assert sm.read_services(tmp_path) == []
    (tmp_path / "nmap_services.json").write_text(json.dumps([1]))
    assert sm.read_services(tmp_path) == []
    (tmp_path / "nmap_services.json").write_text(
        json.dumps({"v": 1, "services": [svc("1.1.1.1", 80, "http"), "junk"]}))
    assert sm.read_services(tmp_path) == [svc("1.1.1.1", 80, "http")]


def test_web_endpoints_include_default_ports():
    s = [svc("1.1.1.1", 80, "http"), svc("1.1.1.1", 443, "https"),
         svc("1.1.1.1", 8080, "http"), svc("1.1.1.1", 8080, "http"), svc("1.1.1.1", 22, "ssh")]
    assert sm.web_endpoints(s) == [("1.1.1.1", 80, False), ("1.1.1.1", 443, True),
                                   ("1.1.1.1", 8080, False)]
