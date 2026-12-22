"""The tests never look a name up: the names in them are look-alikes and some may be live."""

import socket

import pytest


@pytest.fixture(autouse=True)
def no_dns(monkeypatch):
    def refuse(*_args, **_kwargs):
        raise socket.gaierror("the tests stay off the network")

    monkeypatch.setattr(socket, "gethostbyname", refuse)
