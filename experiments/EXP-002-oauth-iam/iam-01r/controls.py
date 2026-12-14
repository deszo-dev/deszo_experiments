"""Client and resource policy exercises, independently of the authorization server."""

from concurrent.futures import ThreadPoolExecutor
import ipaddress
import threading
from urllib.parse import urlsplit


def bound(granted, requested, allowed):
    return granted in allowed and granted == requested


def valid_exchange(confidential, authenticated, registered, redirect, pkce):
    return bool(
        pkce
        and registered
        and registered == redirect
        and (not confidential or authenticated)
    )


def review_response(
    exchange_allowed, status, present, valid, subject_matches, scope_matches
):
    """Unknown claims never imply a credential usable by the application."""
    return all(
        v is True
        for v in (
            exchange_allowed,
            status == 200,
            present,
            valid,
            subject_matches,
            scope_matches,
        )
    )


def metadata_allowed(url, initial, connected, redirect):
    # The resolver and connection are observations supplied by a mock, never network calls.
    u = urlsplit(url)
    return bool(
        u.scheme == "https"
        and u.hostname
        and u.username is None
        and u.port in (None, 443)
        and not u.fragment
        and not redirect
        and initial
        and initial == connected
        and all(
            ipaddress.ip_address(ip).is_global
            and not ipaddress.ip_address(ip).is_multicast
            for ip in initial
        )
    )


def metadata_mock():
    address = ("93.184.216.34",)
    internal = ("127.0.0.1",)
    url = "https://metadata.example/client.json"
    return dict(
        control=metadata_allowed(url, address, address, False),
        redirect_blocked=not metadata_allowed(url, address, address, True),
        private_blocked=not metadata_allowed(url, internal, internal, False),
        dns_change_blocked=not metadata_allowed(url, address, internal, False),
        mixed_blocked=not metadata_allowed(
            url, address + internal, address + internal, False
        ),
        missing_dns_blocked=not metadata_allowed(url, (), (), False),
    )


class Renewal:
    """Model of one serialized, single-use client operation, with no provider connection."""

    def __init__(self):
        self.lock = threading.Lock()
        self.generation = 0
        self.calls = 0
        self.relogin = False

    def renew(self, expected, lost=False):
        with self.lock:
            if self.relogin:
                return "login"
            if self.generation != expected:
                return "already_updated"
            self.calls += 1
            if lost:
                self.relogin = True
                return "login"
            self.generation += 1
            return "updated"


def single_flight():
    state = Renewal()
    gate = threading.Barrier(2)

    def request(_):
        gate.wait(timeout=10)
        return state.renew(0)

    with ThreadPoolExecutor(max_workers=2) as pool:
        events = sorted(pool.map(request, range(2)))
    after = state.renew(1)
    return dict(simultaneous=events, successor=after, dispatches=state.calls)


def lost_reply():
    trials = []
    for delay in (0, 1, 5, 10, 30, 60, 120):
        state = Renewal()
        first = state.renew(0, lost=True)
        # Deliberately clock-independent. Only a new interactive login clears the latch.
        retry = state.renew(0)
        trials.append(
            dict(
                virtual_seconds=delay,
                first=first,
                retry=retry,
                dispatches=state.calls,
                provider_observed=False,
            )
        )
    return trials
