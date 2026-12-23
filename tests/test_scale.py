"""The score uses its whole scale, and every setting does something."""

import re
from pathlib import Path

import pytest

from phishwatch.cli import main
from phishwatch.config import Config
from phishwatch.core.certstream_monitor import CertStreamMonitor
from phishwatch.core.domain_analyzer import DomainAnalyzer
from phishwatch.core.ics_iot_detector import ICSIoTDetector
from phishwatch.core.opensquat_integration import OpenSquatIntegration
from phishwatch.core.threat_classifier import ThreatClassifier

ROOT = Path(__file__).resolve().parent.parent


def score(name, config=None):
    analysis, ics = DomainAnalyzer().analyze(name), ICSIoTDetector().analyze(name)
    return ThreatClassifier(config).calculate_risk(name, analysis, ics), analysis, ics


def test_the_parts_add_up_to_100():
    assert sum(ThreatClassifier.WEIGHTS.values()) == 100


def test_a_name_without_an_industrial_word_can_reach_100():
    points, _, ics = score(
        "paypal-login-verify-account-update-password-qwxzkvjbg0123456789-\u0430.tk"
    )
    assert not ics.is_ics_targeted
    assert points == 100


def test_a_name_with_nothing_in_it_scores_nothing_but_its_missing_answer():
    assert score("example.com")[0] == ThreatClassifier.WEIGHTS["dns"]


@pytest.mark.parametrize("name,level", [
    ("paypal-secure-login-verify-account.tk", "HIGH"),
    ("paypal-login-verify-account.com", "MEDIUM"),
    ("p\u0430ypal-secure-login-verify-account.tk", "CRITICAL"),
])
def test_plain_phishing_names_reach_their_level(name, level):
    assert ThreatClassifier().classify(score(name)[0]) == level


def test_look_alike_letters_are_read_in_both_forms():
    name = "p\u0430ypal-login.com"
    coded = "xn--" + name.split(".")[0].encode("punycode").decode() + ".com"
    for form in (name, coded):
        points, analysis, _ = score(form)
        assert analysis["similarity"]["target"] == "paypal"
        assert analysis["homograph"]["detected"]
        assert points == score(name)[0]
    assert CertStreamMonitor(keywords=["paypal"])._is_interesting(coded)


def test_a_broken_xn_name_is_left_as_it_is():
    assert DomainAnalyzer.readable("xn--99999999999.com") == "xn--99999999999.com"


@pytest.mark.parametrize("name", ["paypal.com", "www.paypal.com", "login.siemens.com"])
def test_the_own_site_of_a_brand_does_not_imitate_it(name):
    assert score(name)[1]["similarity"]["target"] == ""


def test_the_own_site_rule_is_not_a_way_around():
    for name in ("paypal.com-login.tk", "mypaypal.com", "paypal.com.login.tk"):
        assert score(name)[1]["similarity"]["target"] == "paypal", name


def test_the_thresholds_in_the_settings_set_the_levels():
    class Strict(Config):
        CRITICAL_THRESHOLD, HIGH_THRESHOLD, MEDIUM_THRESHOLD = 75, 40, 20

    classifier = ThreatClassifier(Strict())
    levels = [classifier.classify(x) for x in (80, 55, 25, 10)]
    assert levels == ["CRITICAL", "HIGH", "MEDIUM", "MINIMAL"]
    advice = classifier.report("a.com", {}, 80)["recommendations"]
    assert advice[0].startswith("Check the name first: who")


def test_the_command_line_takes_a_brand_of_your_own(monkeypatch, capsys):
    def imitates(*args):
        monkeypatch.setattr("sys.argv", ["phishwatch", "analyze", "dazza-login.example", *args])
        main()
        return re.search(r"Imitates: +(.+)", capsys.readouterr().out).group(1)

    assert imitates() == "no brand"
    assert imitates("--brand", "makeena", "-b", "Dazza") == "dazza"


def test_every_setting_is_used():
    files = [p for p in (ROOT / "phishwatch").rglob("*.py") if p.name != "config.py"]
    code = "".join(p.read_text(encoding="utf-8") for p in files)
    by_flask = {"SECRET_KEY"}
    names = {n for n in vars(Config) if n.isupper()} - by_flask
    assert [n for n in sorted(names) if not re.search(rf"\b{n}\b", code)] == []


def test_every_setting_in_the_example_file_is_read_and_passed_on():
    config = (ROOT / "phishwatch" / "config.py").read_text(encoding="utf-8")
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    example = (ROOT / ".env.example").read_text(encoding="utf-8")
    for name in re.findall(r"^([A-Z_]+)=", example, re.M):
        assert f'"{name}"' in config, name
        assert f"${{{name}:-" in compose, name


def test_opensquat_output_is_read_as_it_is_documented(tmp_path):
    # Stands in for opensquat.py: one object for each keyword, with a list of names
    tool = tmp_path / "opensquat.py"
    tool.write_text(
        "import argparse, json\n"
        "p = argparse.ArgumentParser()\n"
        "p.add_argument('-k', '--keywords'); p.add_argument('-o', '--output')\n"
        "p.add_argument('-t', '--type', choices=['txt', 'json', 'csv'])\n"
        "a = p.parse_args()\n"
        "words = open(a.keywords).read().split()\n"
        "found = [{'keyword': w, 'domains': [{'domain': w + '-login.top'}]} for w in words]\n"
        "json.dump(found, open(a.output, 'w'))\n"
    )
    found = OpenSquatIntegration(str(tool), ["paypal", "okta"]).scan()
    assert [(r["domain"], r["keyword"], r["source"]) for r in found] == [
        ("paypal-login.top", "paypal", "openSquat"), ("okta-login.top", "okta", "openSquat")]


def test_every_brand_it_knows_is_watched():
    watched = Config.DEFAULT_WATCHLIST
    assert [b for b in DomainAnalyzer.KNOWN_BRANDS if not any(w in b for w in watched)] == []


@pytest.mark.parametrize("name", [
    "telegram-login-verify-account.example",
    "fedex-account-update-login.example",
    "outlook-password-reset-verify.example",
])
def test_the_names_people_know_are_scored_as_brands(name):
    points, analysis, _ = score(name)
    assert analysis["similarity"]["target"] == name.split("-")[0]
    assert points >= 50


@pytest.mark.parametrize("name", ["target-practice-club.example", "economic-outlook-2027.example"])
def test_an_everyday_word_alone_stays_out_of_sight(name):
    assert score(name)[0] < 50
