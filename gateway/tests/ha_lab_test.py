#!/usr/bin/env python3
"""게이트웨이 이중화 시험: 게이트웨이 2대 중 1대를 여러 방법으로 고장 내고 통신이 이어지는지 본다.

실행 방법은 lab_test.py와 같고, keepalived가 더 필요하다.
"""

import os
import socket
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import pfw_gateway  # noqa: E402
from lab_test import GATEWAY, HOSTS, NFT, can, check, inside, sh, start, wait_for  # noqa: E402

KEEPALIVED = os.environ.get("PFW_KEEPALIVED", "keepalived")
PAIR = {"gwa": 2, "gwb": 3}
MGMT = GATEWAY["mgmt"][:-1]


def port(gw, zone, state):
    sh(f"ip -n sw link set {gw}-{zone} {state}")


def power(gw, state):
    for zone in GATEWAY:
        port(gw, zone, state)


def holds(gw):
    """이 게이트웨이가 가진 대표 주소의 수."""
    shown = subprocess.run(["ip", "-n", gw, "-4", "-o", "addr"], capture_output=True, text=True, check=True).stdout
    return sum(f" {ip}/32 " in shown for ip in GATEWAY.values())


def active():
    """대표 주소를 한쪽이 모두 갖고 다른 쪽은 하나도 없을 때만 그 이름을 돌려준다."""
    count = {gw: holds(gw) for gw in PAIR}
    return next((gw for gw in PAIR if count[gw] == len(GATEWAY) and sum(count.values()) == len(GATEWAY)), None)


def other(gw):
    return next(g for g in PAIR if g != gw)


class Probe:
    """0.1초마다 새로 접속해 보며 가장 길게 끊긴 시간을 잰다."""

    def __init__(self, ns, target, target_port):
        self.stopped, self.worst, self.count = False, 0.0, 0
        self.thread = threading.Thread(target=inside, args=(ns, self._run, HOSTS[target][1], target_port))
        self.thread.start()

    def _run(self, ip, target_port):
        last = time.monotonic()
        while not self.stopped:
            try:
                with socket.create_connection((ip, target_port), 0.3) as s:
                    s.settimeout(0.3)
                    s.sendall(b"hi")
                    ok = s.recv(8) == b"hi"
            except OSError:
                ok = False
            now = time.monotonic()
            if ok:
                self.worst, last, self.count = max(self.worst, now - last), now, self.count + 1
            time.sleep(0.1)
        self.worst = max(self.worst, time.monotonic() - last)

    def stop(self):
        self.stopped = True
        self.thread.join()
        return self.worst


class Session:
    """계속 열어 두고 쓰는 연결."""

    def __init__(self, ns, target, target_port):
        self.s = inside(ns, socket.create_connection, (HOSTS[target][1], target_port), 2)

    def alive(self, seconds=8):
        self.s.settimeout(seconds)
        try:
            self.s.sendall(b"x")
            return self.s.recv(64) != b""
        except OSError:
            return False


def start_pair(lab, gw):
    lab.start_gateway(gw)
    config = pfw_gateway.Config.load(f"{lab.work}/{gw}.json")
    # 시험 폴더의 상위 폴더는 root 소유가 아닐 수 있어, 실제 설정에서 이 두 줄만 바꾼다.
    text = (pfw_gateway.render_keepalived(config).replace("    enable_script_security\n", "")
            .replace(pfw_gateway.HEALTH_COMMAND, " ".join(lab.gateway_command(gw, "healthy"))))
    with open(f"{lab.work}/{gw}/keepalived.conf", "w") as f:
        f.write(text)
    start_keepalived(lab, gw)


def start_keepalived(lab, gw):
    folder = f"{lab.work}/{gw}"
    lab.start("vrrp-" + gw, gw, KEEPALIVED, "-n", "-l", "-D", "-f", folder + "/keepalived.conf",
              "-p", folder + "/k.pid", "-r", folder + "/v.pid")


def run(lab):
    lab.start_ems()
    lab.login()
    for gw, last in PAIR.items():
        lab.enroll_gateway(gw, ha={"address": f"{MGMT}{last}", "peer": f"{MGMT}{PAIR[other(gw)]}", "virtual_ips": GATEWAY})
    devices = {n: lab.device(n, z) for n, z in (("pc1", "client"), ("pc2", "client"), ("srv", "server"), ("admin", "mgmt"))}
    for device in devices.values():
        lab.beat(device)
    for gw in PAIR:
        start_pair(lab, gw)

    print("\n[1] 정상")
    check("한 대만 대표 주소를 모두 가짐", wait_for(active, 15) is not None)
    check("PC → 업무 서버, 인터넷 허용", wait_for(lambda: can("pc1", "srv", 443) and can("pc1", "web", 443)) is not None)
    time.sleep(6)   # 상태 확인이 양쪽 모두 끝날 때까지

    def roles():
        return sorted(g["role"] for g in lab.call("ems", "GET", "network")["gateways"])
    check("관제 화면에 담당과 대기 표시", wait_for(lambda: roles() == ["active", "standby"]) is not None)
    lab.call("ems", "POST", f"network/devices/{devices['pc2']['id']}/isolate", {"reason": "lab"})
    check("격리는 양쪽에 적용", wait_for(lambda: not can("pc2", "srv", 443)) is not None)

    print("\n[2] 담당 게이트웨이의 전원이 꺼짐")
    first = active()
    office, internet = Session("pc1", "srv", 443), Session("pc1", "web", 443)
    probe = Probe("pc1", "srv", 443)
    time.sleep(1)
    power(first, "down")
    check("다른 게이트웨이가 넘겨받음", wait_for(lambda: holds(other(first)) == len(GATEWAY)) is not None)
    check("쓰던 업무 서버 연결 유지", office.alive())
    check("쓰던 인터넷 연결 유지", internet.alive())
    time.sleep(1)
    worst = probe.stop()
    check(f"새 연결이 끊긴 시간 5초 이내 ({worst:.1f}초)", worst < 5)
    check("격리한 PC는 계속 차단", not can("pc2", "srv", 443) and not can("pc2", "web", 443))
    check("막아야 할 통신은 계속 차단", not can("pc1", "srv", 22) and not can("srv", "web", 443))

    print("\n[3] 고장 났던 게이트웨이가 돌아옴")
    probe = Probe("pc1", "srv", 443)
    power(first, "up")
    time.sleep(8)
    worst = probe.stop()
    check(f"자리를 다시 바꾸지 않고 통신 유지 (가장 긴 간격 {worst:.1f}초)", active() == other(first) and worst < 1.5)

    print("\n[4] 담당 게이트웨이의 선 하나만 빠짐")
    now = active()
    port(now, "client", "down")
    check("다른 게이트웨이가 넘겨받음", wait_for(lambda: active() == other(now)) is not None
          and wait_for(lambda: can("pc1", "srv", 443)) is not None)
    port(now, "client", "up")
    time.sleep(2)

    print("\n[5] 인터넷 회선이 양쪽 모두 끊김")
    for gw in PAIR:
        port(gw, "wan", "down")
    time.sleep(3)
    check("내부 업무는 계속됨", active() is not None and can("pc1", "srv", 443) and not can("pc1", "web", 443))
    for gw in PAIR:
        port(gw, "wan", "up")
    check("회선이 돌아오면 인터넷 복구", wait_for(lambda: active() and can("pc1", "web", 443)) is not None)
    time.sleep(2)

    print("\n[6] 담당 게이트웨이의 관리 프로그램이 멈춤")
    now = active()
    lab.stop(now, kill=True)
    check("정책을 못 받는 쪽이 자리를 넘김", wait_for(lambda: active() == other(now), 25) is not None)
    lab.call("ems", "POST", f"network/devices/{devices['pc1']['id']}/isolate", {"reason": "lab"})
    check("넘겨받은 쪽에서 격리 동작", wait_for(lambda: not can("pc1", "srv", 443)) is not None)
    lab.call("ems", "POST", f"network/devices/{devices['pc1']['id']}/release")
    lab.start_gateway(now)
    check("해제하면 복구", wait_for(lambda: can("pc1", "srv", 443)) is not None)
    time.sleep(6)

    print("\n[7] 점검을 위해 정상 종료")
    now = active()
    probe = Probe("pc1", "srv", 443)
    time.sleep(0.5)
    lab.stop("vrrp-" + now)
    check("다른 게이트웨이가 넘겨받음", wait_for(lambda: active() == other(now)) is not None)
    time.sleep(1)
    worst = probe.stop()
    check(f"새 연결이 끊긴 시간 3초 이내 ({worst:.1f}초)", worst < 3)
    start_keepalived(lab, now)
    time.sleep(6)

    print("\n[8] 관제 서버가 꺼짐")
    lab.stop("ems")
    probe = Probe("pc1", "srv", 443)
    time.sleep(16)
    worst = probe.stop()
    check(f"정상 PC는 계속 통신 (가장 긴 간격 {worst:.1f}초)", active() is not None and worst < 3)
    check("차단도 유지", not can("pc2", "srv", 443))


if __name__ == "__main__":
    start(run, PAIR)
