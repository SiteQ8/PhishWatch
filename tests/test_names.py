"""Short words, the sites of the clouds and the domain under a name."""

import pytest

from phishwatch.core.certstream_monitor import CertStreamMonitor
from phishwatch.core.names import carries, registered


@pytest.mark.parametrize("name,word", [
    ("abb-login.example", "abb"), ("login.abb.example", "abb"), ("abb2026.example", "abb"),
    ("secure-dhl.example", "dhl"), ("mypaypalsite.example", "paypal"),
])
def test_a_word_that_stands_there_counts(name, word):
    assert carries(name, word)


@pytest.mark.parametrize("name,word", [
    ("rabbit.example", "abb"), ("recipes.example", "cip"), ("groups.example", "ups"),
    ("2f1068de-955d-4abb-8d18-15ea960fbe6c.example", "abb"), ("jabbmcw.example", "abb"),
])
def test_a_short_word_inside_another_does_not(name, word):
    assert not carries(name, word)


def test_a_short_name_of_your_own_also_counts_at_the_edge_of_a_word():
    for name in ("mzdpay.example", "my-mzdpay.example", "mymzd.example", "mzd.example"):
        assert carries(name, "mzd", own=True), name
    assert not carries("amzdam.example", "mzd", own=True)
    assert not carries("mzdpay.example", "mzd")


@pytest.mark.parametrize("name,domain", [
    ("login.dazza.example", "dazza.example"), ("www.login.dazza.com.kw", "dazza.com.kw"),
    ("dazza.kw", "dazza.kw"), ("dazza-login.pages.dev", "dazza-login.pages.dev"),
    ("a.b.dazza-login.pages.dev", "dazza-login.pages.dev"),
    ("www.dazza.eastus.cloudapp.azure.com", "dazza.eastus.cloudapp.azure.com"),
])
def test_the_registered_domain(name, domain):
    assert registered(name) == domain


def test_the_addresses_of_the_clouds_are_not_looked_at():
    monitor = CertStreamMonitor(keywords=["aws", "microsoft"])
    assert not monitor._is_interesting("s3-aws.eu-west-1.vpce.amazonaws.com")
    assert monitor._is_interesting("aws-login.example")
    assert not monitor._is_interesting("microsoft.vault.azure.com")
    assert monitor._is_interesting("microsoft-login.eastus.cloudapp.azure.com")
    assert monitor._is_interesting("amazonaws.com.microsoft-login.example")
