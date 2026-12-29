"""정책을 방화벽 규칙으로 바꾸는 부분의 시험. 실제 차단 시험은 lab_test.py에 있다."""

import copy
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from pfw_gateway import Config, ConfigError, Gateway, check_policy, render, render_keepalived  # noqa: E402

CONFIG = {
    "ems_url": "https://10.77.10.5:8090", "ca_file": "/etc/ca.pem", "token": "t" * 43, "wan_interface": "wan0",
    "admin_ips": ["10.77.10.10"],
    "zones": {"mgmt": {"interface": "mgmt0", "network": "10.77.10.0/24"},
              "server": {"interface": "server0", "network": "10.77.20.0/24"},
              "client": {"interface": "eth0.30", "network": "10.77.30.0/24"}},
}
PC = {"zone": "client", "ip": "10.77.30.11", "mac": "02:00:00:00:30:11"}
HA = {"address": "10.77.10.2", "peer": "10.77.10.3",
      "virtual_ips": {"wan": "203.0.113.1", "mgmt": "10.77.10.1", "server": "10.77.20.1", "client": "10.77.30.1"}}
RULE = {"src_zone": "client", "src_ip": None, "dst_zone": "server", "dst_ip": None, "proto": "tcp", "port": 443}


def changed(base, **values):
    return {**copy.deepcopy(base), **values}


def test_valid_policy():
    script, skipped = render(Config(CONFIG), {"devices": [PC], "rules": [RULE]})
    assert skipped == []
    assert "10.77.30.11 . 02:00:00:00:30:11" in script
    assert 'iifname "eth0.30" oifname "server0" tcp dport 443 accept' in script


INJECT = '1 accept; } chain x { type filter hook input priority 0; policy accept; '


@pytest.mark.parametrize("bad", [
    {"ip": INJECT}, {"mac": INJECT}, {"mac": "02:00:00:00:30:11\n"}, {"zone": INJECT}, {"zone": "device"},
    {"ip": "10.77.20.10"}, {"ip": "10.77.30.0"}, {"ip": "10.77.30.255"}, {"ip": None}, {"ip": 1},
    {"zone": "mgmt", "ip": "10.77.10.5"},
])
def test_bad_device_is_left_out(bad):
    script, skipped = render(Config(CONFIG), {"devices": [changed(PC, **bad)], "rules": []})
    assert len(skipped) == 1
    assert script == render(Config(CONFIG), {})[0]


@pytest.mark.parametrize("bad", [
    {"port": "443 accept"}, {"port": True}, {"port": 0}, {"port": 65536}, {"proto": INJECT}, {"src_zone": "internet"},
    {"dst_zone": "client"}, {"dst_ip": INJECT}, {"src_ip": "0.0.0.0/0"}, {"dst_zone": INJECT},
])
def test_bad_rule_is_left_out(bad):
    script, skipped = render(Config(CONFIG), {"devices": [], "rules": [changed(RULE, **bad)]})
    assert len(skipped) == 1
    assert script == render(Config(CONFIG), {})[0]


@pytest.mark.parametrize("junk", [None, 1, "x", [], {}])
def test_junk_items_do_not_crash(junk):
    assert len(render(Config(CONFIG), {"devices": [junk], "rules": [junk]})[1]) == 2


@pytest.mark.parametrize("bad", [
    {"ems_url": "http://10.77.10.5:8090"}, {"ems_url": "https://ems.example.com"}, {"ems_url": "https://10.77.20.5"},
    {"token": "x"}, {"token": "a" * 30 + "\r\nX: y"}, {"wan_interface": "mgmt0"}, {"wan_interface": 'a" accept'},
    {"admin_ips": ["10.77.30.11"]}, {"zones": {}}, {"zones": {"mgmt": {"interface": "a", "network": "10.77.10.1/24"}}},
    {"zones": {**CONFIG["zones"], "device": {"interface": "d0", "network": "10.77.0.0/16"}}},
    {"zones": {**CONFIG["zones"], "other": {"interface": "d0", "network": "10.78.0.0/16"}}},
])
def test_bad_config_is_refused(bad):
    with pytest.raises(ConfigError):
        Config(changed(CONFIG, **bad))


@pytest.mark.parametrize("bad", [None, [], {}, {"version": "x", "devices": [], "rules": []}, {"version": "0" * 16, "devices": {}, "rules": []}])
def test_bad_policy_shape(bad):
    with pytest.raises(ValueError):
        check_policy(bad)


def test_pair_rules():
    script, _ = render(Config(changed(CONFIG, ha=HA)), {})
    assert 'iifname "mgmt0" ip saddr 10.77.10.3 meta l4proto vrrp accept' in script
    assert "snat ip to 203.0.113.1" in script and "masquerade" not in script
    single, _ = render(Config(CONFIG), {})
    assert "vrrp" not in single and "masquerade" in single


@pytest.mark.parametrize("ip", ["10.77.10.1", "10.77.10.2", "10.77.10.3"])
def test_gateway_address_is_not_a_device(ip):
    _, skipped = render(Config(changed(CONFIG, ha=HA)), {"devices": [changed(PC, zone="mgmt", ip=ip)], "rules": []})
    assert len(skipped) == 1


def test_pair_differs_only_in_addresses():
    """우선순위가 같아야 고장 났던 장비가 돌아올 때 자리가 다시 바뀌지 않는다."""
    one, two = (render_keepalived(Config(changed(CONFIG, ha=changed(HA, address=a, peer=b)))).splitlines()
                for a, b in (("10.77.10.2", "10.77.10.3"), ("10.77.10.3", "10.77.10.2")))
    assert [a.strip() for a, b in zip(one, two, strict=True) if a != b] == ["unicast_src_ip 10.77.10.2", "10.77.10.3"]


@pytest.mark.parametrize("ha", [{}, [], "x", *(changed(HA, **bad) for bad in (
    {"address": "10.77.30.2"}, {"peer": "10.77.10.2"}, {"peer": "10.77.10.5"}, {"address": "x\n}"},
    {"virtual_ips": {"mgmt": "10.77.10.1"}}, {"virtual_ips": {**HA["virtual_ips"], "server": "10.77.30.9"}},
    {"virtual_ips": {**HA["virtual_ips"], "wan": "10.77.20.9"}}, {"virtual_ips": {**HA["virtual_ips"], "mgmt": "10.77.10.10"}},
))])
def test_bad_pair_config_is_refused(ha):
    with pytest.raises(ConfigError):
        Config(changed(CONFIG, ha=ha))


def test_single_gateway_has_no_keepalived_config():
    with pytest.raises(ConfigError):
        render_keepalived(Config(CONFIG))


def test_health_expires(tmp_path, monkeypatch):
    gateway = Gateway(Config(CONFIG), str(tmp_path))
    assert not gateway.healthy()
    now = [1000.0]
    monkeypatch.setattr("pfw_gateway.time.monotonic", lambda: now[0])
    gateway.mark_healthy()
    assert gateway.healthy()
    now[0] += 11
    assert not gateway.healthy()
    now[0] = 5.0   # 재부팅하면 시계가 처음부터 다시 간다
    assert not gateway.healthy()


def test_seen_devices(tmp_path, monkeypatch):
    import builtins
    import io
    table = """IP address       HW type     Flags       HW address            Mask     Device
10.77.30.11      0x1         0x2         02:00:00:00:30:11     *        eth0.30
10.77.30.12      0x1         0x0         00:00:00:00:00:00     *        eth0.30
10.77.10.5       0x1         0x2         02:00:00:00:10:05     *        mgmt0
203.0.113.9      0x1         0x2         02:00:00:00:00:09     *        wan0
"""
    real = builtins.open
    monkeypatch.setattr(builtins, "open", lambda p, *a, **k: io.StringIO(table) if p == "/proc/net/arp" else real(p, *a, **k))
    assert Gateway(Config(CONFIG), str(tmp_path)).seen() == [PC]   # 확인 안 된 주소, 관제 서버, 인터넷 쪽은 뺀다
