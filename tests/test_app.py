"""What the dashboard is given: levels from the settings, and sources its filter knows."""

import os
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
