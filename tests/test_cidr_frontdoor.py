"""CLI front door for IP/CIDR seeds: authorization gates + scope admission."""
import ipaddress

import pytest

from runner import cli, scope, stages


@pytest.fixture
def spy(monkeypatch, tmp_path):
    class Spy:
        seed_nets = None
        scope = None
        ran = False
    s = Spy()
    real = stages.set_seed_networks

    def fake_set(nets):
        s.seed_nets = list(nets)
        real(nets)

    def fake_run(args, target, outdir, skip, spec=None):
        s.ran = True
        s.scope = scope.active()
        return 0

    monkeypatch.setattr(stages, "set_seed_networks", fake_set)
    monkeypatch.setattr(cli, "_run", fake_run)
    s.out = tmp_path
    yield s
    stages.reset_seed()
    scope.reset()


def run_main(spy, capsys, argv):
    rc = cli.main(argv + ["-o", str(spy.out), "--no-banner", "--no-track"])
    return rc, capsys.readouterr().err


def test_private_cidr_refused_without_flag(spy, capsys):
    rc, err = run_main(spy, capsys, ["10.0.0.0/24"])
    assert rc == 2 and "private" in err and "--allow-private" in err
    assert spy.seed_nets is None and not spy.ran


def test_private_cidr_allowed_sets_seed(spy, capsys):
    rc, _ = run_main(spy, capsys, ["10.0.0.0/24", "--allow-private"])
    assert rc == 0 and spy.seed_nets == [ipaddress.ip_network("10.0.0.0/24")]


def test_public_block_refused_without_flag(spy, capsys):
    rc, err = run_main(spy, capsys, ["203.0.113.0/24"])
    assert rc == 2 and "public" in err and "--allow-public" in err


def test_single_public_ip_allowed_without_flag(spy, capsys):
    rc, _ = run_main(spy, capsys, ["203.0.113.5"])
    assert rc == 0 and spy.seed_nets == [ipaddress.ip_network("203.0.113.5/32")]


def test_block_over_max_hosts_refused(spy, capsys):
    rc, err = run_main(spy, capsys, ["10.0.0.0/8", "--allow-private"])
    assert rc == 2 and "max-hosts" in err and not spy.ran


def test_ipv6_refused(spy, capsys):
    rc, _ = run_main(spy, capsys, ["2001:db8::/32"])
    assert rc == 2


def test_scope_admits_block_denies_outside(spy, capsys):
    run_main(spy, capsys, ["10.0.0.0/24", "--allow-private"])
    s = spy.scope
    assert s.host_allowed("10.0.0.5") and not s.host_allowed("10.0.1.5")


def test_domain_sets_no_seed(spy, capsys):
    rc, _ = run_main(spy, capsys, ["example.com"])
    assert rc == 0 and spy.seed_nets is None


def test_seed_reset_after_run(spy, capsys):
    run_main(spy, capsys, ["10.0.0.0/24", "--allow-private"])
    assert not stages.seed_authorized("10.0.0.5")
