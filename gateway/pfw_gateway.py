#!/usr/bin/env python3
"""보안 게이트웨이 에이전트 (Linux, Python 3.10 이상, 추가 패키지 없음).

관제 서버에서 정책을 받아 nftables 규칙으로 바꾼다. 패킷은 커널이 처리하고 이 프로그램은 규칙만 관리한다.

- 정책에 있는 장비만 통신할 수 있다. 나머지는 관제 서버에만 연결된다.
- 관제 서버와 끊기면 마지막 정책을 유지한다. 정책을 받은 적이 없으면 모두 막는다.
- 관제 서버가 보낸 값은 형식을 다시 검사한 뒤에만 규칙에 넣는다.
"""

import argparse
import http.client
import ipaddress
import json
import os
import re
import signal
import ssl
import subprocess
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request

ZONES = ("mgmt", "server", "client", "device")
TABLE = "pfw"
MAX_POLICY = 4 << 20


class ConfigError(Exception):
    pass


class Config:
    """설치할 때 정하는 값. 구역과 랜 포트의 연결은 이 파일만 믿고 관제 서버가 바꿀 수 없다."""

    def __init__(self, data: dict):
        try:
            url = urllib.parse.urlsplit(data["ems_url"])
            self.ems_url = data["ems_url"].rstrip("/")
            self.ems_ip = ipaddress.IPv4Address(url.hostname)   # DNS 없이도 동작하도록 IP만 받는다
            self.ems_port = url.port or 443
            self.ca_file = data["ca_file"]
            self.token = data["token"].strip()
            self.wan = _interface(data["wan_interface"])
            self.admins = [ipaddress.IPv4Address(ip) for ip in data["admin_ips"]]
            self.zones = {}
            for name, zone in data["zones"].items():
                if name not in ZONES:
                    raise ConfigError(f"모르는 구역입니다: {name}")
                self.zones[name] = (_interface(zone["interface"]), ipaddress.IPv4Network(zone["network"]))
        except (KeyError, TypeError, AttributeError, ValueError) as e:
            raise ConfigError(f"설정이 잘못됐습니다: {e!r}")
        if url.scheme != "https":
            raise ConfigError("ems_url은 https:// 로 시작해야 합니다")
        if not re.fullmatch(r"[A-Za-z0-9_-]{20,128}", self.token):
            raise ConfigError("토큰 형식이 아닙니다")
        ports = [self.wan] + [i for i, _ in self.zones.values()]
        if len(set(ports)) != len(ports):
            raise ConfigError("한 포트를 두 구역에 쓸 수 없습니다")
        nets = [n for _, n in self.zones.values()]
        if any(a.overlaps(b) for i, a in enumerate(nets) for b in nets[i + 1:]):
            raise ConfigError("구역의 주소 범위가 겹칩니다")
        if "mgmt" not in self.zones or self.ems_ip not in self.zones["mgmt"][1]:
            raise ConfigError("관제 서버는 관리 구역(mgmt) 안에 있어야 합니다")
        if any(ip not in self.zones["mgmt"][1] for ip in self.admins):
            raise ConfigError("관리자 PC는 관리 구역(mgmt) 안에 있어야 합니다")

    @classmethod
    def load(cls, path: str) -> "Config":
        try:
            with open(path, encoding="utf-8") as f:
                return cls(json.load(f))
        except (OSError, ValueError) as e:
            raise ConfigError(f"설정을 읽을 수 없습니다 {path}: {e}")


def _interface(name) -> str:
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}", name):
        raise ConfigError(f"랜 포트 이름이 잘못됐습니다: {name!r}")
    return name


# ---------------------------------------------------------------- 정책을 nftables 규칙으로

def _device(config: Config, item: dict) -> tuple:
    zone, ip, mac = item["zone"], ipaddress.IPv4Address(item["ip"]), str(item["mac"])
    if zone not in config.zones:
        raise ValueError("이 게이트웨이에 없는 구역")
    network = config.zones[zone][1]
    if ip not in network or ip in (network.network_address, network.broadcast_address):
        raise ValueError(f"{zone} 구역의 주소가 아님")
    if ip == config.ems_ip:
        raise ValueError("관제 서버는 장비로 등록하지 않음")
    if not re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", mac):
        raise ValueError("MAC 형식 오류")
    return zone, ip, mac


def _rule(config: Config, item: dict) -> str:
    src, dst, proto, port = item["src_zone"], item["dst_zone"], item["proto"], item["port"]
    if src not in config.zones or (dst not in config.zones and dst != "internet") or src == dst:
        raise ValueError("이 게이트웨이에 없는 구역")
    if proto not in ("tcp", "udp") or type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("프로토콜 또는 포트 오류")
    parts = [f'iifname "{config.zones[src][0]}"', f'oifname "{config.wan if dst == "internet" else config.zones[dst][0]}"']
    if item.get("src_ip"):
        parts.append(f"ip saddr {ipaddress.IPv4Address(item['src_ip'])}")
    if item.get("dst_ip"):
        parts.append(f"ip daddr {ipaddress.IPv4Address(item['dst_ip'])}")
    return " ".join(parts + [f"{proto} dport {port} accept"])


def render(config: Config, policy: dict) -> tuple:
    """(nft 스크립트, 건너뛴 항목). 항목 하나가 잘못돼도 나머지는 적용한다. 건너뛰면 그만큼 더 막힌다."""
    devices, rules, skipped = {}, [], []
    for item in policy.get("devices", []):
        try:
            zone, ip, mac = _device(config, item)
            devices[ip] = mac
        except (ValueError, KeyError, TypeError) as e:
            skipped.append(f"장비 {str(item)[:80]}: {e}")
    for item in policy.get("rules", []):
        try:
            rules.append(_rule(config, item))
        except (ValueError, KeyError, TypeError, AttributeError) as e:
            skipped.append(f"규칙 {str(item)[:80]}: {e}")

    def elements(values):
        return f"elements = {{ {', '.join(values)} }}" if values else ""

    ems, port = config.ems_ip, config.ems_port
    spoof = "\n".join(f'        iifname "{i}" ip saddr != {n} counter name dropped drop' for i, n in config.zones.values())
    # 인터넷 쪽 포트로 내부 주소를 달고 들어오는 패킷도 위조다.
    spoof += "\n" + "\n".join(f'        iifname "{config.wan}" ip saddr {n} counter name dropped drop' for _, n in config.zones.values())
    inside = ", ".join(f'"{i}"' for i, _ in config.zones.values())
    mgmt = config.zones["mgmt"][0]
    admin = (f'        iifname "{mgmt}" ip saddr {{ {", ".join(map(str, config.admins))} }} tcp dport 22 accept'
             if config.admins else "")
    allowed = "\n".join("        " + r for r in rules)
    script = f"""table inet {TABLE}
delete table inet {TABLE}
table inet {TABLE} {{
    counter dropped {{ }}
    set known {{
        type ipv4_addr . ether_addr
        {elements([f"{ip} . {mac}" for ip, mac in devices.items()])}
    }}
    set known_ip {{
        type ipv4_addr
        {elements([str(ip) for ip in devices])}
    }}
    chain input {{
        type filter hook input priority filter; policy drop;
        iifname "lo" accept
{spoof}
        ct state invalid drop
        ct state established,related accept
{admin}
        iifname {{ {inside} }} icmp type echo-request limit rate 10/second accept
    }}
    chain forward {{
        type filter hook forward priority filter; policy drop;
        meta nfproto ipv6 counter name dropped drop
{spoof}
        ct state invalid counter name dropped drop

        # 관제 서버에는 격리된 장비도 연결할 수 있어야 상태를 보고하고 해제될 수 있다.
        iifname {{ {inside} }} ip daddr {ems} tcp dport {port} accept
        iifname "{mgmt}" ip saddr {ems} tcp sport {port} ct state established accept

        # 이미 맺은 연결보다 먼저 검사하므로, 격리하면 쓰던 연결도 바로 끊긴다.
        iifname {{ {inside} }} ip saddr . ether saddr != @known goto refused
        oifname {{ {inside} }} ip daddr != @known_ip goto refused

        ct state established,related accept
{allowed}
        goto refused
    }}
    chain refused {{
        limit rate 5/second log prefix "pfw-drop "
        counter name dropped drop
    }}
    chain postrouting {{
        type nat hook postrouting priority srcnat; policy accept;
        oifname "{config.wan}" masquerade
    }}
}}
"""
    return script, skipped


# ---------------------------------------------------------------- 적용과 동기화

class Gateway:
    def __init__(self, config: Config, state_dir: str, nft: str = "nft"):
        self.config, self.nft = config, nft
        self.cache = os.path.join(state_dir, "policy.json")
        self.applied, self.error, self.skipped = "", "", []

    def _nft(self, *args, script=None) -> str:
        done = subprocess.run([self.nft, *args], input=script, capture_output=True, text=True, timeout=30)
        if done.returncode:
            raise RuntimeError(done.stderr.strip()[:400] or "nft 실패")
        return done.stdout

    def apply(self, policy: dict):
        """nft는 스크립트 전체를 한 번에 바꾼다. 오류가 있으면 이전 규칙이 그대로 남는다."""
        script, skipped = render(self.config, policy)
        self._nft("-f", "-", script=script)
        self.applied, self.skipped, self.error = policy["version"], skipped, ""

    def boot(self):
        """켜질 때: 저장한 정책, 없으면 모두 차단. 규칙이 들어간 뒤에만 패킷 전달을 켠다."""
        policy = {"version": "", "devices": [], "rules": []}
        try:
            with open(self.cache, encoding="utf-8") as f:
                policy = check_policy(json.load(f))
        except FileNotFoundError:
            pass
        except (OSError, ValueError) as e:
            log(f"저장한 정책을 읽을 수 없어 모두 차단합니다: {e}")
        self.apply(policy)
        for key, value in (("ipv4/conf/all/send_redirects", "0"), ("ipv4/conf/all/accept_redirects", "0"),
                           ("ipv6/conf/all/forwarding", "0"), ("ipv4/ip_forward", "1")):
            path = f"/proc/sys/net/{key}"
            if os.path.exists(path):
                with open(path, "w") as f:
                    f.write(value)

    def dropped(self):
        """차단한 패킷 수. 규칙 표가 사라졌으면 None."""
        try:
            data = json.loads(self._nft("-j", "list", "counter", "inet", TABLE, "dropped"))
            return next(o["counter"]["packets"] for o in data["nftables"] if "counter" in o)
        except (RuntimeError, ValueError, KeyError, StopIteration, OSError, subprocess.SubprocessError):
            return None

    def sync(self):
        policy = self._fetch()
        if policy["version"] == self.applied:
            return
        try:
            self.apply(policy)
        except (RuntimeError, OSError, subprocess.SubprocessError) as e:
            self.error = f"정책 {policy['version']} 적용 실패: {e}"
            log(self.error)
            return
        self._save(policy)
        log(f"정책 {self.applied} 적용: 장비 {len(policy['devices'])}대, 규칙 {len(policy['rules'])}개, 건너뜀 {len(self.skipped)}개")

    def _fetch(self) -> dict:
        body = json.dumps({"applied": self.applied, "error": self.error[:500], "skipped": [s[:200] for s in self.skipped[:20]],
                           "dropped": self.dropped() or 0}).encode()
        request = urllib.request.Request(
            self.config.ems_url + "/api/v1/gateway/sync", data=body, method="POST",
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {self.config.token}"})
        # 시스템 인증서 대신 지정한 CA만 믿고, 프록시와 주소 넘김은 따르지 않는다.
        tls = ssl.create_default_context(cafile=self.config.ca_file)
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=tls), NoRedirect)
        with opener.open(request, timeout=10) as response:
            data = response.read(MAX_POLICY + 1)
        if len(data) > MAX_POLICY:
            raise ValueError("정책이 너무 큽니다")
        return check_policy(json.loads(data))

    def _save(self, policy: dict):
        tmp = self.cache + ".tmp"
        with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as f:
            json.dump(policy, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.cache)

    def run(self, interval: float, stop: threading.Event):
        self.boot()
        online = None
        while not stop.is_set():
            try:
                if self.dropped() is None:
                    log("방화벽 규칙이 사라져 다시 적용합니다")
                    self.boot()
                self.sync()
                if online is not True:
                    log("관제 서버에 연결했습니다")
                online = True
            except (OSError, ValueError, RuntimeError, http.client.HTTPException, subprocess.SubprocessError) as e:   # URLError와 TLS 오류는 OSError의 하위 종류다
                if online is not False:
                    log(f"관제 서버에 연결할 수 없어 현재 정책을 유지합니다: {e}")
                online = False
            stop.wait(interval)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def check_policy(policy) -> dict:
    if (not isinstance(policy, dict) or not isinstance(policy.get("version"), str)
            or not re.fullmatch(r"[0-9a-f]{16}", policy["version"])
            or not isinstance(policy.get("devices"), list) or not isinstance(policy.get("rules"), list)):
        raise ValueError("정책 형식이 아닙니다")
    return policy


def log(message: str):
    print(message, flush=True)


def main():
    parser = argparse.ArgumentParser(description="보안 게이트웨이 에이전트")
    parser.add_argument("--config", default="/etc/pfw-gateway/config.json")
    parser.add_argument("--state-dir", default="/var/lib/pfw-gateway")
    parser.add_argument("--interval", type=float, default=2)
    parser.add_argument("--nft", default="nft")
    parser.add_argument("command", choices=("check", "boot", "run"),
                        help="check: 설정만 확인, boot: 저장한 정책 적용, run: 계속 동기화")
    args = parser.parse_args()
    try:
        gateway = Gateway(Config.load(args.config), args.state_dir, args.nft)
        if args.command == "check":
            print(render(gateway.config, {})[0])
        elif args.command == "boot":
            gateway.boot()
        else:
            stop = threading.Event()
            for name in (signal.SIGTERM, signal.SIGINT):
                signal.signal(name, lambda *_: stop.set())
            gateway.run(args.interval, stop)
    except (ConfigError, RuntimeError, OSError) as e:
        sys.exit(f"오류: {e}")


if __name__ == "__main__":
    main()
