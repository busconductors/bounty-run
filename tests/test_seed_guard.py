import ipaddress

from runner import stages


def test_host_allowed_without_seed_matches_is_global():
    stages.reset_seed()
    assert stages._host_allowed("8.8.8.8") is True
    assert stages._host_allowed("10.0.0.5") is False


def test_seed_authorizes_only_its_block():
    stages.set_seed_networks([ipaddress.ip_network("10.0.0.0/24")])
    try:
        assert stages._host_allowed("10.0.0.5") is True
        assert stages._host_allowed("10.0.1.5") is False
        assert stages._host_allowed("192.168.1.1") is False
        assert stages._is_global("10.0.0.5") is False
    finally:
        stages.reset_seed()


def test_reset_clears_seed():
    stages.set_seed_networks([ipaddress.ip_network("10.0.0.0/24")])
    stages.reset_seed()
    assert stages._host_allowed("10.0.0.5") is False
