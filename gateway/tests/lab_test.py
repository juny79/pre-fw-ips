#!/usr/bin/env python3
"""가상 보안망 시험: 진짜 관제 서버, 게이트웨이, 방화벽(nftables)을 가상 장비 여러 대에 올리고 접속해 본다.

실행 (Linux, Python 3.12 이상, nftables와 관제 서버 패키지 필요):
    unshare -Urnm --map-root-user python3 gateway/tests/lab_test.py      # 관리자 권한 없이
    sudo unshare -nm python3 gateway/tests/lab_test.py                   # 위 방법이 막힌 환경
별도 네트워크 공간에서 돌기 때문에 이 PC의 실제 네트워크에는 영향이 없다.
"""

import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, "ems-server"))
import auth  # noqa: E402

NFT = os.environ.get("PFW_NFT", "nft")
EMS = "10.77.10.5"
STALE = 8
HOSTS = {   # 이름: (구역 스위치, 주소)
    "ems": ("mgmt", EMS), "admin": ("mgmt", "10.77.10.10"), "srv": ("server", "10.77.20.10"),
    "pc1": ("client", "10.77.30.11"), "pc2": ("client", "10.77.30.12"), "prn": ("device", "10.77.40.10"), "web": ("wan", "203.0.113.10"),
}
GATEWAY = {"mgmt": "10.77.10.1", "server": "10.77.20.1", "client": "10.77.30.1", "device": "10.77.40.1", "wan": "203.0.113.1"}
LISTEN = {"srv": (22, 443), "pc1": (445,), "pc2": (445,), "web": (443, 4444), "prn": (80, 9100), "admin": (445,)}
MAC = {name: f"02:00:00:00:00:{i + 1:02x}" for i, name in enumerate(HOSTS)}
results = []


def sh(command: str):
    subprocess.run(command.split(), check=True)


def inside(ns: str, func, *args):
    """다른 가상 장비의 네트워크에서 함수를 실행한다. 네트워크 공간은 스레드마다 따로다."""
    box = {}

    def work():
        with open(f"/run/netns/{ns}") as f:
            os.setns(f.fileno(), os.CLONE_NEWNET)
        try:
            box["value"] = func(*args)
        except Exception as e:
            box["error"] = e
    thread = threading.Thread(target=work)
    thread.start()
    thread.join()
    if "error" in box:
        raise box["error"]
    return box["value"]


def _connect(ip, port, source=None):
    try:
        with socket.create_connection((ip, port), 0.7, (source, 0) if source else None) as s:
            s.settimeout(0.7)
            s.sendall(b"hi")
            return s.recv(8) == b"hi"
    except OSError:
        return False


def can(ns, target, port, source=None):
    return inside(ns, _connect, HOSTS[target][1] if target in HOSTS else target, port, source)


def serve(ns, port):
    def start():
        listener = socket.create_server(("0.0.0.0", port))

        def echo(conn):
            with conn:
                try:
                    while data := conn.recv(64):
                        conn.sendall(data)
                except OSError:
                    pass

        def loop():
            while True:
                threading.Thread(target=echo, args=(listener.accept()[0],), daemon=True).start()
        threading.Thread(target=loop, daemon=True).start()
    inside(ns, start)


def check(name, ok):
    results.append(bool(ok))
    print(("통과  " if ok else "실패  ") + name, flush=True)


def wait_for(condition, seconds=10):
    started = time.monotonic()
    while time.monotonic() - started < seconds:
        if condition():
            return time.monotonic() - started
        time.sleep(0.1)
    return None


def build_network(gateways):
    """gateways: {이름: 구역마다 쓰는 주소의 마지막 숫자}. PC와 서버의 기본 경로는 언제나 GATEWAY(.1)다."""
    sh("mount -t tmpfs tmpfs /run")
    for name in [*HOSTS, *gateways, "sw"]:
        sh(f"ip netns add {name}")
        sh(f"ip -n {name} link set lo up")
    for zone, address in GATEWAY.items():
        sh(f"ip -n sw link add {zone} type bridge")
        sh(f"ip -n sw link set {zone} up")
        for gw, last in gateways.items():
            sh(f"ip -n {gw} link add {zone}0 type veth peer name {gw}-{zone} netns sw")
            sh(f"ip -n sw link set {gw}-{zone} master {zone} up")
            sh(f"ip -n {gw} addr add {address[:-1]}{last}/24 dev {zone}0")
            sh(f"ip -n {gw} link set {zone}0 up")
    for name, (zone, address) in HOSTS.items():
        sh(f"ip -n {name} link add eth0 address {MAC[name]} type veth peer name p-{name} netns sw")
        sh(f"ip -n sw link set p-{name} master {zone} up")
        sh(f"ip -n {name} addr add {address}/24 dev eth0")
        sh(f"ip -n {name} link set eth0 up")
        if zone != "wan":   # 인터넷 쪽 서버는 내부 주소로 가는 길을 모른다. 주소 변환이 되어야만 응답이 온다.
            sh(f"ip -n {name} route add default via {GATEWAY[zone]}")
        if zone == "client":   # 실제 스위치의 "포트 격리" 설정과 같은 역할
            sh(f"bridge -n sw link set dev p-{name} isolated on")


class Lab:
    def __init__(self, work):
        self.work = work
        self.cookie = None
        self.otp_step = 0
        self.processes = {}
        self.beating = {}
        sh(f"openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=lab "
           f"-addext subjectAltName=IP:{EMS} -keyout {work}/key.pem -out {work}/cert.pem")
        self.tls = ssl.create_default_context(cafile=f"{work}/cert.pem")

    def start(self, name, ns, *command, **env):
        log = open(f"{self.work}/{name}.log", "a")
        self.processes[name] = subprocess.Popen(["ip", "netns", "exec", ns, *command], stdout=log, stderr=log,
                                                env={**os.environ, **env})

    def stop(self, name, kill=False):
        process = self.processes.pop(name)
        process.kill() if kill else process.terminate()
        process.wait(10)

    def start_ems(self):
        code = (f"import sys; sys.path.insert(0, {os.path.join(ROOT, 'ems-server')!r})\n"
                "import app, auth, network, uvicorn\n"
                f"app.DB_PATH = {self.work + '/ems.db'!r}; network.STALE_SECONDS = {STALE}; network.GAP_SECONDS = 4\n"
                "app.init_db(); c = app.get_db()\n"
                "if not auth.has_admin(c):\n"
                "    auth.set_password(c, 'admin', 'lab-only-password-1', 'x')\n"
                "    secret = auth.otp_secret('admin', 'lab')\n"
                "    assert auth.enroll_otp(c, 'admin', 'lab', auth.otp_code(secret, auth.otp_step()))\n"
                f"    open({self.work + '/otp'!r}, 'w').write(secret.hex())\n"
                "c.close()\n"
                "uvicorn.run(app.app, **app.server_options())")
        self.start("ems", "ems", sys.executable, "-c", code, EMS_HOST=EMS, EMS_ALLOWED_HOSTS=EMS, EMS_DATA_DIR=self.work + "/keys",
                   EMS_TLS_CERT=self.work + "/cert.pem", EMS_TLS_KEY=self.work + "/key.pem")
        assert wait_for(lambda: inside("ems", self._listening), 20), "관제 서버가 켜지지 않음"

    @staticmethod
    def _listening():
        try:
            socket.create_connection((EMS, 8090), 0.5).close()
            return True
        except OSError:
            return False

    def gateway_command(self, gw, command):
        return [sys.executable, "-I", self.work + "/pfw_gateway.py", "--config", f"{self.work}/{gw}.json",
                "--state-dir", f"{self.work}/{gw}", "--nft", NFT, command]

    def enroll_gateway(self, gw, **extra):
        os.makedirs(f"{self.work}/{gw}", exist_ok=True)
        shutil.copy(os.path.join(ROOT, "gateway", "pfw_gateway.py"), self.work)
        token = self.call("ems", "POST", "network/gateways", {"name": gw})["token"]
        with open(f"{self.work}/{gw}.json", "w") as f:
            json.dump({"ems_url": f"https://{EMS}:8090", "ca_file": self.work + "/cert.pem", "token": token,
                       "wan_interface": "wan0", "admin_ips": [HOSTS["admin"][1]],
                       "zones": {z: {"interface": z + "0", "network": GATEWAY[z][:-1] + "0/24"} for z in GATEWAY if z != "wan"},
                       **extra}, f)

    def start_gateway(self, gw="gw"):
        self.start(gw, gw, *self.gateway_command(gw, "run"))

    def call(self, ns, method, path, body=None, token=None):
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        elif self.cookie:
            headers["Cookie"] = self.cookie
        request = urllib.request.Request(f"https://{EMS}:8090/api/v1/{path}", method=method, headers=headers,
                                         data=None if body is None else json.dumps(body).encode())

        def send():
            with urllib.request.urlopen(request, timeout=3, context=self.tls) as response:
                if response.headers.get("Set-Cookie"):
                    self.cookie = response.headers["Set-Cookie"].split(";")[0]
                return json.loads(response.read())
        return inside(ns, send)

    def login(self):
        with open(self.work + "/otp") as f:
            secret = bytes.fromhex(f.read())
        # 한 번 쓴 코드는 다시 쓸 수 없으므로 30초 안에 다시 로그인하면 다음 코드를 쓴다.
        self.otp_step = max(auth.otp_step(), self.otp_step + 1)
        self.call("ems", "POST", "auth/login", {"username": "admin", "password": "lab-only-password-1",
                                                "otp": auth.otp_code(secret, self.otp_step)})

    def device(self, ns, zone):
        agent = self.call("ems", "POST", "endpoints", {"name": ns})
        device = self.call("ems", "POST", "network/devices", {
            "name": ns, "zone": zone, "ip": HOSTS[ns][1], "mac": MAC[ns], "agent_id": agent["agent_id"]})
        return {"ns": ns, "id": device["id"], "token": agent["token"]}

    def beat(self, device, on=True):
        """백신이 하는 상태 보고를 흉내 낸다."""
        self.beating[device["ns"]] = on
        if on:
            def loop():
                while self.beating[device["ns"]]:
                    try:
                        self.heartbeat(device)
                    except OSError:
                        pass
                    time.sleep(1.5)
            threading.Thread(target=loop, daemon=True).start()

    def heartbeat(self, device, ns=None):
        return self.call(ns or device["ns"], "POST", "agent/heartbeat", {
            "hostname": device["ns"], "os": "lab", "agent_version": "0", "signature_version": 1, "realtime": True}, device["token"])

    def ransomware(self, device):
        self.call(device["ns"], "POST", "agent/events", {"events": [{
            "event_id": os.urandom(16).hex(), "occurred_at": int(time.time()), "kind": "ransomware", "severity": "malicious",
            "rule": "Ransom_Decoy_Touched", "description": "lab", "path": "x", "sha256": "", "action": "none"}]}, device["token"])


def main(work, run, gateways):
    build_network(gateways)
    for name, ports in LISTEN.items():
        for port in ports:
            serve(name, port)
    lab = Lab(work)
    try:
        run(lab)
    finally:
        for name in list(lab.processes):
            lab.stop(name)
        if not all(results):
            for name in sorted(f for f in os.listdir(work) if f.endswith(".log")):
                print(f"--- {name}", open(f"{work}/{name}").read()[-3000:], sep="\n")
    print(f"\n{sum(results)}/{len(results)} 통과")
    return all(results) and len(results) > 0


def run(lab):
    lab.start_ems()
    lab.login()
    lab.enroll_gateway("gw")
    lab.start_gateway()
    pc1, pc2, srv, admin = (lab.device(n, z) for n, z in (("pc1", "client"), ("pc2", "client"), ("srv", "server"), ("admin", "mgmt")))

    lab.call("ems", "POST", "network/devices", {"name": "프린터", "zone": "device", "ip": HOSTS["prn"][1], "mac": MAC["prn"]})

    print("\n[1] 백신이 보고하지 않는 장비")
    check("관제 서버에는 연결됨", wait_for(lambda: inside("pc1", lab._listening)) is not None)
    time.sleep(2.5)
    check("업무 서버와 인터넷 차단", not can("pc1", "srv", 443) and not can("pc1", "web", 443))

    print("\n[2] 백신이 정상인 장비")
    for device in (pc1, pc2, srv, admin):
        lab.beat(device)
    check("PC → 업무 서버 443 허용", wait_for(lambda: can("pc1", "srv", 443)) is not None)
    check("PC → 인터넷 443 허용 (주소 변환 포함)", can("pc1", "web", 443))
    check("PC → 서버 원격 접속 22 차단", not can("pc1", "srv", 22))
    check("관리자 PC → 서버 22 허용", wait_for(lambda: can("admin", "srv", 22)) is not None)
    check("PC → 프린터 출력 9100만 허용", can("pc1", "prn", 9100) and not can("pc1", "prn", 80))
    check("프린터 → 서버, 인터넷 차단", not can("prn", "srv", 443) and not can("prn", "web", 443))
    check("PC → 관리 구역 차단", not can("pc1", "admin", 445))
    check("서버 → 인터넷 차단 (유출, 원격 조종 경로)", not can("srv", "web", 443) and not can("srv", "web", 4444))
    check("서버 → PC 차단", not can("srv", "pc1", 445))
    check("인터넷 → 내부 차단", not can("web", "srv", 443))
    check("같은 구역 PC끼리 차단 (스위치 포트 격리)", not can("pc1", "pc2", 445))

    print("\n[3] 위장")
    sh("ip -n pc1 addr add 10.77.30.50/24 dev eth0")
    sh("ip -n pc1 neigh flush dev eth0")   # 방금 꽂은 장비처럼 게이트웨이의 MAC부터 묻게 한다
    check("등록하지 않은 주소 차단", not can("pc1", "srv", 443, "10.77.30.50"))
    sh("ip -n pc1 addr add 10.77.10.10/32 dev eth0")
    check("다른 구역(관리자 PC) 주소 사칭 차단", not can("pc1", "srv", 22, "10.77.10.10"))
    sh("ip -n pc2 link set eth0 address 02:00:00:00:00:99")
    check("등록한 MAC이 아니면 차단", not can("pc2", "srv", 443))
    sh(f"ip -n pc2 link set eth0 address {MAC['pc2']}")

    print("\n[4] 랜섬웨어 경보 → 자동 격리")
    live = inside("pc1", socket.create_connection, (HOSTS["srv"][1], 443), 2)
    live.settimeout(0.3)

    def alive():
        try:
            live.sendall(b"x")
            return live.recv(64) != b""
        except OSError:
            return False
    check("격리 전 연결 유지 중", alive())
    started = time.monotonic()
    lab.ransomware(pc1)
    took = wait_for(lambda: not alive())
    check(f"쓰던 연결까지 끊김 ({time.monotonic() - started:.1f}초, 확인 대기 0.3초 포함)", took is not None)
    live.close()
    check("인터넷 차단, 관제 서버 연결은 유지", not can("pc1", "web", 443) and inside("pc1", lab._listening))
    check("다른 PC는 영향 없음", wait_for(lambda: can("pc2", "srv", 443)) is not None)
    lab.call("ems", "POST", f"network/devices/{pc1['id']}/release")
    check("관리자가 해제하면 복구", wait_for(lambda: can("pc1", "srv", 443)) is not None)

    print("\n[5] 서버는 승인 후 격리")
    lab.ransomware(srv)
    time.sleep(3)
    check("경보만으로는 서버를 끊지 않음", can("pc1", "srv", 443))
    lab.call("ems", "POST", f"network/devices/{srv['id']}/isolate", {"reason": "lab"})
    check("승인하면 서버 격리", wait_for(lambda: not can("pc1", "srv", 443)) is not None)
    lab.call("ems", "POST", f"network/devices/{srv['id']}/release")
    assert wait_for(lambda: can("pc1", "srv", 443)) is not None

    print("\n[6] 백신이 꺼진 PC")
    lab.beat(pc2, False)
    check("보고가 끊기면 차단", wait_for(lambda: not can("pc2", "srv", 443), STALE + 8) is not None)
    lab.heartbeat(pc2, ns="pc1")
    time.sleep(2.5)
    check("다른 PC에서 토큰을 훔쳐 써도 복구되지 않음", not can("pc2", "srv", 443))

    print("\n[7] 장애")
    lab.stop("ems")
    time.sleep(STALE + 3)
    check("관제 서버가 꺼져도 정상 PC는 계속 통신", can("pc1", "srv", 443))
    check("관제 서버가 꺼져도 차단은 유지", not can("pc2", "srv", 443) and not can("pc1", "srv", 22))
    lab.stop("gw")
    check("게이트웨이 프로그램이 꺼져도 규칙 유지", can("pc1", "srv", 443) and not can("pc1", "srv", 22))
    sh(f"ip netns exec gw {NFT} flush ruleset")
    lab.start_gateway()
    check("재시작하면 저장한 정책 복구", wait_for(lambda: not can("pc1", "srv", 22)) is not None
          and can("pc1", "srv", 443) and not can("pc2", "srv", 443))
    lab.start_ems()
    steady = all((time.sleep(0.5), can("pc1", "srv", 443))[1] for _ in range(6))
    check("관제 서버가 돌아올 때 정상 PC가 끊기지 않음", steady)
    sh(f"ip netns exec gw {NFT} flush ruleset")
    check("누가 방화벽 규칙을 지워도 다시 적용", can("pc1", "srv", 22) and wait_for(lambda: not can("pc1", "srv", 22)) is not None
          and can("pc1", "srv", 443))
    lab.login()
    gateway = lab.call("ems", "GET", "network")["gateways"][0]
    found = wait_for(lambda: "10.77.30.50" in [d["ip"] for d in lab.call("ems", "GET", "assets")["unregistered"]], 35)
    check("등록하지 않은 주소를 자산 화면에서 발견", found is not None)
    check("관제 화면에 게이트웨이 상태 표시", gateway["applied"] and not gateway["error"] and not gateway["skipped"])


def start(run, gateways):
    folder = tempfile.mkdtemp(prefix="pfw-lab-")
    try:
        ok = main(folder, run, gateways)
    finally:
        shutil.rmtree(folder, ignore_errors=True)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    start(run, {"gw": 1})
