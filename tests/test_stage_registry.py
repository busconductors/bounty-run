"""C5: stage registry parity with the old hard-coded cli lists."""
import argparse

from runner import stage_registry as sr

# The exact literal that lived in cli.py before the registry.
LEGACY_STAGE_IDS = ["subs", "panel", "live", "cf", "origin", "nmap", "waf", "dork", "tls",
                    "nikto", "vuln", "content", "api", "param", "secret", "metis",
                    "headers", "cors", "tech", "headi", "noauth", "shots", "svcenum", "exposure", "takeover"]
LEGACY_OPT_IN = {"nmap", "tls", "nikto", "metis", "headi", "noauth", "shots", "svcenum"}


def _args(**kw):
    ns = argparse.Namespace(nmap=False, tls=False, nikto=False, metis=False, headi=False, noauth=False,
                            shots=False, svcenum=False)
    for k, v in kw.items():
        setattr(ns, k, v)
    return ns


def _legacy_planned(args, skip):
    return [s for s in LEGACY_STAGE_IDS
            if s not in skip and (s not in LEGACY_OPT_IN or getattr(args, s))]


class TestParity:
    def test_stage_ids_identical(self):
        assert sr.STAGE_IDS == LEGACY_STAGE_IDS

    def test_total_stages(self):
        assert sr.TOTAL_STAGES == 25

    def test_opt_in_set_identical(self):
        assert sr.OPT_IN_STAGES == LEGACY_OPT_IN

    def test_origin_deep_is_child(self):
        assert sr.SPEC["origin_deep"].parent == "origin"
        assert "origin_deep" not in sr.STAGE_IDS

    def test_ports_is_opt_in_child_of_nmap(self):
        spec = sr.SPEC["ports"]
        assert spec.parent == "nmap" and spec.opt_in_flag == "naabu"
        assert "ports" not in sr.STAGE_IDS and "ports" not in sr.OPT_IN_STAGES
        assert sr.stage_allowed(spec, _args(), set()) == (False, None)
        assert sr.stage_allowed(spec, _args(naabu=True), set())[0] is True
        assert sr.stage_allowed(spec, _args(naabu=True), {"ports"})[0] is False
        assert "ports" not in sr.planned(_args(nmap=True, naabu=True), set())

    def test_shots_is_appended_opt_in_stage_22_after_tech(self):
        spec = sr.SPEC["shots"]
        assert (spec.num, spec.title, spec.tier) == (22, "WEB SCREENSHOTS", sr.Tier.ACTIVE)
        assert spec.opt_in_flag == "shots" and spec.parent is None
        assert sr.STAGE_IDS.index("shots") > sr.STAGE_IDS.index("tech")
        assert sr.stage_allowed(spec, _args(), set()) == (False, None)
        assert sr.stage_allowed(spec, _args(shots=True), set())[0] is True

    def test_svcenum_is_appended_opt_in_stage_23_after_shots(self):
        spec = sr.SPEC["svcenum"]
        assert (spec.num, spec.title, spec.tier) == (23, "SERVICE ENUMERATION", sr.Tier.INTRUSIVE)
        assert spec.opt_in_flag == "svcenum" and spec.parent is None
        assert sr.STAGE_IDS.index("svcenum") == sr.STAGE_IDS.index("shots") + 1
        assert sr.stage_allowed(spec, _args(), set()) == (False, None)
        assert sr.stage_allowed(spec, _args(svcenum=True), set())[0] is True

    def test_exposure_is_appended_active_stage_24_not_opt_in(self):
        spec = sr.SPEC["exposure"]
        assert (spec.num, spec.title, spec.tier) == (24, "EXPOSED SOURCE / SECRETS", sr.Tier.ACTIVE)
        assert spec.opt_in_flag is None and spec.parent is None
        assert sr.STAGE_IDS.index("exposure") == sr.STAGE_IDS.index("svcenum") + 1
        assert sr.stage_allowed(spec, _args(), set())[0] is True
        assert sr.stage_allowed(spec, _args(), {"exposure"}) == (False, "skipped")

    def test_takeover_is_appended_active_stage_25_not_opt_in(self):
        spec = sr.SPEC["takeover"]
        assert (spec.num, spec.title, spec.tier) == (25, "SUBDOMAIN TAKEOVER", sr.Tier.ACTIVE)
        assert spec.opt_in_flag is None and spec.parent is None
        assert sr.STAGE_IDS[-1] == "takeover" and sr.STAGE_IDS[-2] == "exposure"
        assert sr.stage_allowed(spec, _args(), set())[0] is True
        assert sr.stage_allowed(spec, _args(), {"takeover"}) == (False, "skipped")

    def test_planned_default(self):
        args, skip = _args(), set()
        assert sr.planned(args, skip) == _legacy_planned(args, skip)

    def test_planned_all_opt_in(self):
        args = _args(nmap=True, tls=True, nikto=True, metis=True, headi=True, noauth=True, shots=True, svcenum=True)
        skip = set()
        assert sr.planned(args, skip) == _legacy_planned(args, skip)

    def test_planned_with_skips(self):
        for skip in (set(), {"subs"}, {"vuln", "secret"}, {"dork", "tls", "nmap"}):
            args = _args(nmap=True, tls=True)
            assert sr.planned(args, skip) == _legacy_planned(args, skip), skip


class TestGate:
    def test_skip_blocks(self):
        ok, reason = sr.stage_allowed(sr.SPEC["subs"], _args(), {"subs"})
        assert ok is False and reason == "skipped"

    def test_opt_in_silently_skipped(self):
        ok, reason = sr.stage_allowed(sr.SPEC["nmap"], _args(), set())
        assert ok is False and reason is None

    def test_opt_in_runs_when_set(self):
        ok, _ = sr.stage_allowed(sr.SPEC["nmap"], _args(nmap=True), set())
        assert ok is True

    def test_oast_is_soft_vuln_still_runs(self):
        ok, _ = sr.stage_allowed(sr.SPEC["vuln"], _args(no_oast=True), set())
        assert ok is True
        assert sr.oast_enabled(_args(no_oast=True)) is False


class TestContractFixture:
    """contract/stages.v1.json is the cross-language stage list the Go modules test against."""

    def test_fixture_matches_registry(self):
        from pathlib import Path

        from runner import introspect

        path = Path(__file__).resolve().parent.parent / "contract" / "stages.v1.json"
        assert path.is_file(), (
            "contract/stages.v1.json is missing; regenerate with "
            "`python -m runner.introspect --stages-fixture`")
        assert path.read_text() == introspect.stages_fixture_text(), (
            "contract/stages.v1.json differs from runner.stage_registry.STAGES; regenerate with "
            "`python -m runner.introspect --stages-fixture` and update every parity site "
            "(tui stageIDs/optInFlags/toggles, core Options/Argv/presets)")
