"""The reader of the certificate logs, against a small log that lives in this file."""

import json
import re
from datetime import datetime, timedelta, timezone

import pytest

from phishwatch.core.certificate_logs import FILE, CertificateLogs, families, file_at

HOST = "https://log.example/"


def part(name, first, last, url=HOST, state="usable"):
    day = lambda n: (datetime.now(timezone.utc) + timedelta(days=n)).strftime("%Y-%m-%dT%H:%M:%SZ")  # noqa: E731
    return {"description": f"Example {name}", "monitoring_url": url, "state": {state: {}},
            "temporal_interval": {"start_inclusive": day(first), "end_exclusive": day(last)}}


class Log:
    """A log of `size` certificates, whose number i carries the name n<i>.example."""

    def __init__(self, size, parts=None):
        self.size, self.asked, self.down, self.names = size, [], (), {}
        self.parts = parts or [part("Tuscolo2027h1", -30, 150)]

    def get(self, url):
        self.asked.append(url.replace(HOST, ""))
        if any(word in url for word in self.down):
            raise RuntimeError("no answer")
        if "log_list" in url:
            return json.dumps({"operators": [{"name": "Example", "tiled_logs": self.parts}]})
        if url.endswith("checkpoint"):
            return f"log.example\n{self.size}\nhash\n"
        number, count = re.search(r"tile/names/([x\d/]+?)(?:\.p/(\d+))?$", url).groups()
        first = int(re.sub(r"[x/]", "", number)) * FILE
        lines = [{"Timestamp": n * 1000, "DNS": self.names.get(n, [f"n{n}.example"])}
                 for n in range(first, first + int(count or FILE))]
        return "".join(json.dumps(line) + "\n" for line in lines)


def reader(log):
    found = []
    logs = CertificateLogs(lambda names, name, seen: found.append((names[0], seen)), log.get)
    logs.logs = logs.open()
    return logs, logs.logs[0], found


def test_a_file_of_a_large_log_has_its_number_cut_in_threes():
    assert file_at(1234567) == "x001/x234/567"
    assert file_at(42, 8) == "042.p/8"


def test_it_begins_with_the_last_full_file_and_goes_on():
    log = Log(1000)
    logs, own, found = reader(log)
    assert logs.catch_up(own) == 1
    assert found[0] == ("n512.example", 512.0) and len(found) == 256
    log.size = 1300
    assert logs.catch_up(own) == 2
    assert found[-1][0] == "n1279.example" and len(found) == 768


def test_what_a_quiet_log_holds_is_read_before_the_file_is_full_and_once():
    log = Log(520)
    logs, own, found = reader(log)
    logs.catch_up(own)
    assert len(found) == 256
    own["read"] -= 61
    logs.catch_up(own)
    assert "tile/names/002.p/8" in log.asked and len(found) == 264
    log.size = 800
    logs.catch_up(own)
    assert len(found) == len(set(found)) == 512


def test_a_certificate_that_is_logged_twice_is_found_once():
    log = Log(512)
    log.names = {300: ["twice.example"], 301: ["twice.example"]}
    logs, own, found = reader(log)
    logs.catch_up(own)
    assert len(found) == 255


def test_a_log_that_ran_far_ahead_is_taken_up_at_its_end():
    log = Log(512)
    logs, own, found = reader(log)
    logs.catch_up(own)
    log.size = FILE * 2000
    logs.catch_up(own)
    assert found[-1][0] == f"n{FILE * 2000 - 1}.example" and len(found) == 512


def test_only_the_parts_that_receive_new_certificates_are_read():
    log = Log(512, [part("Tuscolo2026h1", -300, -10), part("Tuscolo2027h1", -30, 150),
                    part("Tuscolo2027h2", 150, 330), part("Tuscolo2028h1", 330, 510),
                    part("Gouda2027h1", -30, 150, state="retired")])
    logs, _, _ = reader(log)
    assert [own["name"] for own in logs.logs] == ["Example Tuscolo2027h1", "Example Tuscolo2027h2"]


def test_a_log_that_keeps_its_names_to_itself_makes_room_for_another():
    names = ["Willow", "Tuscolo", "Gouda", "Eszigno", "Sycamore", "Other", "Third"]
    log = Log(512, [part(f"{n}2027h1", -30, 150, f"https://{n.lower()}.example/") for n in names])
    log.down = ("gouda.example/tile",)
    logs, _, _ = reader(log)
    assert [own["name"].split()[-1][:-6] for own in logs.logs] == [
        "Sycamore", "Willow", "Tuscolo", "Eszigno", "Other"]


def test_no_answer_is_an_error_that_the_caller_sees():
    log = Log(512)
    log.down = ("checkpoint",)
    with pytest.raises(RuntimeError):
        CertificateLogs(lambda *_: None, log.get).open()


def test_the_public_list_is_read_in_the_order_of_the_logs_that_hold_most():
    parts = [part(f"{n}2027h1", -30, 150) for n in ("Eszigno", "Sycamore")]
    logs = families({"operators": [{"tiled_logs": parts}]}, datetime.now(timezone.utc))
    assert [name for name in logs if logs[name]] == ["Sycamore", "Eszigno"]
