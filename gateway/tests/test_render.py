"""정책을 방화벽 규칙으로 바꾸는 부분의 시험. 실제 차단 시험은 lab_test.py에 있다."""

import copy
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from pfw_gateway import Config, ConfigError, check_policy, render  # noqa: E402

CONFIG = {
    "ems_url": "https://10.77.10.5:8090", "ca_file": "/etc/ca.pem", "token": "t" * 43, "wan_interface": "wan0",
    "admin_ips": ["10.77.10.10"],
    "zones": {"mgmt": {"interface": "mgmt0", "network": "10.77.10.0/24"},
              "server": {"interface": "server0", "network": "10.77.20.0/24"},
              "client": {"interface": "eth0.30", "network": "10.77.30.0/24"}},
}
PC = {"zone": "client", "ip": "10.77.30.11", "mac": "02:00:00:00:30:11"}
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
