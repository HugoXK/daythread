"""Network fault injection for the chaos harness (#112, slice 3).

A packet can leave the process at exactly two places in the egress guard:
``net._resolve`` (DNS) and the ``connect`` of the pinned connection, which ends
in ``socket.create_connection`` (TCP). This harness patches both, so the three
network failures a connector meets -- a refused SYN, a connect timeout, and a
half-open connection that completes the handshake but never answers -- are
staged without a socket at all.

``no_real_network`` is the tripwire behind that claim: while it is open, the
three stdlib diallers raise ``NetworkTouched`` and are recorded, so a code path
that still tries to reach the network fails the test loudly instead of passing
on a live connection. The recorder is asserted empty by every test; that
assertion is what "the test path issued no real DNS/TCP" means here.
"""

import contextlib
import socket
from unittest import mock

from daythread import net

# A public address used only for vetting: nothing is ever dialled to it.
PUBLIC_IP = "93.184.216.34"
PUBLIC_IP_ALT = "93.184.216.35"
PUBLIC_HOST = "connector.example"


class NetworkTouched(AssertionError):
    """A code path used a real resolver or dialler."""


class DialRecorder:
    """Records and refuses every real dial attempt."""

    def __init__(self):
        self.calls = []

    def tripwire(self, name):
        def refuse(*args, **kwargs):
            self.calls.append((name, args))
            raise NetworkTouched(
                "{} reached the real network with {!r}".format(name, args)
            )

        return refuse


@contextlib.contextmanager
def no_real_network():
    """Fail the test if anything resolves a name or opens a real socket."""
    recorder = DialRecorder()
    patchers = [
        mock.patch.object(socket, "create_connection", recorder.tripwire("create_connection")),
        mock.patch.object(socket, "socket", recorder.tripwire("socket")),
        mock.patch.object(socket, "getaddrinfo", recorder.tripwire("getaddrinfo")),
    ]
    for patcher in patchers:
        patcher.start()
    try:
        yield recorder
    finally:
        for patcher in reversed(patchers):
            patcher.stop()
    if recorder.calls:
        raise NetworkTouched("the test path dialled: {}".format(recorder.calls))


@contextlib.contextmanager
def vetted_addresses(*addresses):
    """Answer DNS locally with public addresses, so no resolver is consulted."""
    wanted = list(addresses) or [PUBLIC_IP]
    with mock.patch.object(net, "_resolve", lambda host, port: list(wanted)):
        yield wanted


class FakeResponse:
    """The slice of ``http.client.HTTPResponse`` the guard reads."""

    def __init__(self, body=b"", status=200, headers=(), read_error=None):
        self.body = body
        self.status = status
        self.headers = list(headers)
        self.read_error = read_error
        self.closed = False

    def getheaders(self):
        return list(self.headers)

    def getheader(self, name, default=None):
        for key, value in self.headers:
            if key.lower() == name.lower():
                return value
        return default

    def read(self, size=-1):
        if self.read_error is not None:
            raise self.read_error
        body, self.body = self.body, b""
        return body

    def close(self):
        self.closed = True


class ScriptedConnection:
    """Stands in for the guard's pinned connection at a chosen failure point."""

    def __init__(self, mode, response=None):
        self.mode = mode
        self.response = response
        self.address = None
        self.request = None
        self.headers = []
        self.closed = False

    def putrequest(self, method, path, **kwargs):
        self.request = (method, path)

    def putheader(self, key, value):
        self.headers.append((key, value))

    def endheaders(self, body=None):
        if self.mode == "refused":
            raise ConnectionRefusedError(111, "Connection refused")
        if self.mode == "connect_timeout":
            raise TimeoutError("timed out")

    def getresponse(self):
        if self.mode == "half_open":
            # The handshake completed and the request was sent; the peer never
            # answers, so the read timeout is what ends the call.
            raise TimeoutError("timed out")
        return self.response

    def close(self):
        self.closed = True


@contextlib.contextmanager
def connection_fault(mode, response=None):
    """Replace the TCP connect with one scripted connection per vetted address.

    ``mode`` is one mode for every attempt, or a sequence consumed in resolver
    order (``["refused", "ok"]`` refuses the first address and answers on the
    second).
    """
    made = []
    modes = list(mode) if isinstance(mode, (list, tuple)) else None

    def connect(target, address, policy):
        chosen = modes[len(made)] if modes and len(made) < len(modes) else (
            modes[-1] if modes else mode
        )
        connection = ScriptedConnection(chosen, response)
        connection.address = address
        made.append(connection)
        return connection

    with mock.patch.object(net, "_connect", connect):
        yield made
