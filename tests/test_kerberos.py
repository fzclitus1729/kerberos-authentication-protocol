import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from kerberos import Client, Clock, KDC, KerberosError, Service  # noqa: E402
from kerberos.crypto import random_key  # noqa: E402


@pytest.fixture
def env():
    clock = Clock()
    kdc = KDC("TEST.LOCAL", clock)
    kdc.add_user("alice", "pw")
    svc = Service("svc/a", kdc.add_service("svc/a"), clock)
    return clock, kdc, svc


def test_full_flow(env):
    _, kdc, svc = env
    c = Client("alice", "pw", kdc); c.login()
    assert "alice" in c.access(svc)


def test_wrong_password(env):
    _, kdc, _ = env
    with pytest.raises(KerberosError) as e:
        Client("alice", "sai", kdc).login()
    assert e.value.code == "KRB_AP_ERR_BAD_INTEGRITY"


def test_unknown_principal(env):
    _, kdc, _ = env
    with pytest.raises(KerberosError) as e:
        Client("bob", "pw", kdc).login()
    assert e.value.code == "KDC_ERR_C_PRINCIPAL_UNKNOWN"


def test_replay_rejected(env):
    _, kdc, svc = env
    c = Client("alice", "pw", kdc); c.login(); c.get_service_ticket(svc.name)
    t, a = c.build_ap_req(svc.name)
    svc.ap_req(t, a)
    with pytest.raises(KerberosError) as e:
        svc.ap_req(t, a)
    assert e.value.code == "KRB_AP_ERR_REPEAT"


def test_ticket_expired(env):
    clock, kdc, svc = env
    c = Client("alice", "pw", kdc); c.login(); c.get_service_ticket(svc.name)
    clock.advance(7200)
    with pytest.raises(KerberosError) as e:
        c.access(svc)
    assert e.value.code == "KRB_AP_ERR_TKT_EXPIRED"


def test_clock_skew(env):
    _, kdc, _ = env
    c = Client("alice", "pw", kdc, Clock(offset=600)); c.login()
    with pytest.raises(KerberosError) as e:
        c.get_service_ticket("svc/a")
    assert e.value.code == "KRB_AP_ERR_SKEW"


def test_fake_service_rejected(env):
    clock, kdc, svc = env
    c = Client("alice", "pw", kdc); c.login()
    fake = Service(svc.name, random_key(), clock)
    with pytest.raises(KerberosError):
        c.access(fake)


def test_tampered_ticket(env):
    _, kdc, svc = env
    c = Client("alice", "pw", kdc); c.login(); c.get_service_ticket(svc.name)
    t, k = c._cache[svc.name]
    c._cache[svc.name] = (t[:-2] + b"AA", k)
    with pytest.raises(KerberosError):
        c.access(svc)
