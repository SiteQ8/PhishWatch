"""What the dashboard is given: levels from the settings, and sources its filter knows."""

import os
import re
import subprocess
import sys

import pytest

pytest.importorskip("flask_socketio")

from phishwatch.app import PhishWatch  # noqa: E402
from phishwatch.config import Config  # noqa: E402


def message(*names, log="Google 'Argon2026h1' log"):
    """A certificate as CertStream sends it."""
    return {"message_type": "certificate_update", "data": {
        "seen": 1766400000.0, "source": {"name": log, "url": "ct.example/log/"},
        "leaf_cert": {"all_domains": list(names), "issuer": {"O": "Example CA"}}}}


def listening(config=None):
    pw = PhishWatch(config)
    pw.certstream._callback = pw._on_domain_found
    return pw


def test_the_certstream_filter_finds_what_certstream_sent():
    pw = listening()
    pw.certstream._process(message("paypal-secure-login-verify-account.tk"))
    pw._on_domain_found("okta-login-auth-reset-password.ga", {"source": "openSquat"})

    def get(source):
        answer = pw.app.test_client().get(f"/api/v2/detections?source={source}")
        return answer.get_json()["detections"]

    stream, squat = get("certstream"), get("opensquat")
    assert [d["domain"] for d in stream] == ["paypal-secure-login-verify-account.tk"]
    assert [d["domain"] for d in squat] == ["okta-login-auth-reset-password.ga"]
    assert stream[0]["log"] == "Google 'Argon2026h1' log"


def test_a_certificate_in_two_logs_is_one_detection():
    pw = listening()
    name = "paypal-login-verify-account.tk"
    pw.certstream._process(message("*." + name, name))
    pw.certstream._process(message(name, log="Another log"))
    assert [d["domain"] for d in pw.detections] == [name]


def test_the_levels_follow_the_settings():
    class Strict(Config):
        CRITICAL_THRESHOLD, HIGH_THRESHOLD, MEDIUM_THRESHOLD = 75, 60, 10

    pw = listening(Strict())
    loud = "paypal-secure-login-verify-account.tk"
    for name in (loud, "paypal-login.com"):
        pw.certstream._process(message(name))
    assert pw._calc_stats()["critical"] == 1
    assert [d["domain"] for d in pw._filter("critical", "all")] == [loud]
    assert [d["domain"] for d in pw._filter("medium", "all")] == ["paypal-login.com"]


def test_a_brand_you_add_is_scored_like_the_built_in_ones():
    pw = listening()
    client = pw.app.test_client()
    name = "dazza-secure-login-verify-account.example"
    pw.certstream._process(message(name))
    assert pw.detections == []  # nobody has told it about this brand yet

    client.post("/api/v2/keywords", json={"keyword": " Dazza "})
    pw.certstream._process(message(name, name.replace("dazza", "paypal")))
    mine, builtin = [next(d for d in pw.detections if d["similarity"]["target"] == brand)
                     for brand in ("dazza", "paypal")]
    assert mine["domain"] == name
    assert mine["similarity"]["score"] == builtin["similarity"]["score"]
    assert mine["threat_level"] == builtin["threat_level"] == "MEDIUM"

    client.delete("/api/v2/keywords", json={"keyword": "dazza"})
    pw.certstream._process(message("another-" + name))
    assert len(pw.detections) == 2


def test_the_added_word_reaches_both_sources_and_no_other_dashboard():
    before = list(Config.DEFAULT_WATCHLIST)
    pw = listening()
    words = pw.app.test_client().post("/api/v2/keywords", json={"keyword": "dazza"}).get_json()
    assert words["keywords"] == before + ["dazza"]
    assert pw.certstream.keywords == pw.opensquat.keywords == before + ["dazza"]
    assert Config.DEFAULT_WATCHLIST == listening().words == before


def test_your_brands_can_stand_in_the_settings():
    code = (
        "from phishwatch.app import PhishWatch\n"
        "pw = PhishWatch()\n"
        "print(pw.brands, [b in pw.words for b in pw.brands], pw.analyzer.own_brands)\n"
    )
    run = subprocess.run(
        [sys.executable, "-W", "ignore", "-c", code],
        capture_output=True, text=True, env={**os.environ, "BRANDS": "Dazza, makeena,,"},
    )
    both = "['dazza', 'makeena']"
    assert run.stdout.strip() == f"{both} [True, True] {both}", run.stderr


def test_a_coded_name_is_given_as_the_eye_reads_it():
    pw = listening()
    seen = "p\u0430ypal-login-verify.example"
    coded = seen.encode("idna").decode()
    assert coded.startswith("xn--pypal-login-verify-")
    pw.certstream._process(message(coded))
    found = pw.detections[0]
    assert (found["domain"], found["readable"]) == (coded, seen)
    assert found["homograph"]["chars"] == {"\u0430": "a"}
    checked = pw.app.test_client().post("/api/v2/analyze", json={"domain": coded}).get_json()
    assert (checked["readable"], checked["lookalikes"]) == (seen, {"\u0430": "a"})


def test_ids_stay_apart_when_the_list_is_full():
    class Small(Config):
        MAX_DETECTIONS = 2

    pw = listening(Small())
    for i in range(5):
        pw.certstream._process(message(f"paypal-login-verify-{i}.tk"))
    assert [d["id"] for d in pw.detections] == [5, 4]


def test_the_log_level_is_the_one_in_the_settings():
    code = "import logging, phishwatch.app; print(logging.getLogger().level)"
    run = subprocess.run(
        [sys.executable, "-W", "ignore", "-c", code],
        capture_output=True, text=True, env={**os.environ, "LOG_LEVEL": "WARNING"},
    )
    assert run.stdout.strip() == "30", run.stderr


def test_the_dashboard_loads_nothing_from_outside():
    client = listening().app.test_client()
    page = client.get("/").get_data(as_text=True)
    files = re.findall(r'<(?:script|link|img)[^>]+(?:src|href)="([^"]+)"', page)
    assert files and all(f.startswith("/static/") for f in files), files
    assert [f for f in files if client.get(f).status_code != 200] == []


def test_a_domain_is_listed_once_with_the_first_of_its_names():
    pw = listening()
    for name in ("login.paypal-verify-account.tk", "secure.paypal-verify-account.tk"):
        pw.certstream._process(message(name))
    assert [d["domain"] for d in pw.detections] == ["login.paypal-verify-account.tk"]
    assert pw.detections[0]["registered"] == "paypal-verify-account.tk"


def test_dns_is_asked_beside_the_reading_and_only_for_names_that_can_reach_the_list():
    pw = PhishWatch()
    pw.certstream._callback = pw._on_certificate_name
    pw.certstream._process(message("paypal-secure-login-verify-account.tk", "paypal-shop.example"))
    assert pw.detections == []
    assert pw._to_look_up.qsize() == 1
    pw._on_domain_found(*pw._to_look_up.get())
    assert [d["domain"] for d in pw.detections] == ["paypal-secure-login-verify-account.tk"]


def test_the_status_says_how_much_was_read_and_whether_it_is_silent():
    pw = listening()
    pw.certstream._process(message("garden.example"))
    ask = lambda: pw.app.test_client().get("/api/v2/status").get_json()["certificates"]  # noqa: E731
    assert ask() == {"read": 1, "latest": "2025-12-22T10:40:00Z", "silent": False}
    pw.certstream._running, pw.certstream._heard = True, 0.0
    assert ask()["silent"] is True


def test_the_built_in_words_can_be_left_out():
    class Mine(Config):
        BRANDS, BUILT_IN_WORDS = ["dazza"], False

    pw = PhishWatch(Mine())
    assert pw.words == ["dazza"]
    assert not pw.certstream._is_interesting("paypal-login.example")
    assert pw.certstream._is_interesting("dazza-login.example")
