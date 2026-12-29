# -*- coding: utf-8 -*-
"""
점검 보고서: 모은 로그와 자산 정보에서 확인할 일을 골라 인쇄용 HTML 한 장으로 만든다.

- 관제 화면의 시뮬레이션 값은 쓰지 않는다. 에이전트와 게이트웨이가 실제로 보낸 데이터만 쓴다.
- 확인하지 않은 것을 안전하다고 쓰지 않는다. 데이터가 없으면 없다고 표시한다.
- 고객 밖으로 나갈 수 있는 문서다. 로그 원문, 계정 이름, 실행한 명령은 싣지 않는다.
- 장비 이름과 프로그램 이름에는 공격자가 정한 글자가 들어올 수 있다. 모든 값을 escape해서 넣는다.
"""

import re
import sqlite3
from collections import Counter, defaultdict
from datetime import date, datetime, timedelta, timezone
from html import escape
from typing import List, Optional

import assets

KST = timezone(timedelta(hours=9))
DAY = 86400
MAX_DAYS = 400
SILENT = DAY                 # 이보다 오래 로그가 없으면 끊긴 것으로 본다
GUESS_FAILURES = 10          # 같은 주소에서 이만큼 실패한 뒤 성공하면 비밀번호를 알아낸 것일 수 있다
MANY_FAILURES = 100
EOL_NOTICE = timedelta(days=90)

LEVELS = ("긴급", "높음", "보통")

RISKY_PORTS = {
    21: ("FTP", "보통"), 23: ("Telnet", "높음"), 1433: ("SQL Server", "보통"), 1521: ("Oracle DB", "보통"),
    2375: ("Docker 원격 관리", "높음"), 3306: ("MySQL/MariaDB", "보통"), 3389: ("원격 데스크톱", "보통"),
    5432: ("PostgreSQL", "보통"), 5900: ("VNC 원격 제어", "보통"), 6379: ("Redis", "보통"),
    9200: ("Elasticsearch", "보통"), 11211: ("Memcached", "보통"), 27017: ("MongoDB", "보통"),
}

# 제조사의 무료 보안 업데이트가 끝나는 날. 유료 연장 지원은 따로 확인해야 한다.
OS_END = [
    (r"Windows 7\b", date(2020, 1, 14)), (r"Windows 8\.1", date(2023, 1, 10)),
    (r"Windows 10\b(?!.*LTSC)", date(2025, 10, 14)),
    (r"Windows Server 2008", date(2020, 1, 14)), (r"Windows Server 2012", date(2023, 10, 10)),
    (r"Windows Server 2016", date(2027, 1, 12)), (r"Windows Server 2019", date(2029, 1, 9)),
    (r"Ubuntu 16\.04", date(2021, 4, 30)), (r"Ubuntu 18\.04", date(2023, 5, 31)), (r"Ubuntu 20\.04", date(2025, 5, 31)),
    (r"CentOS (Linux )?(release )?6", date(2020, 11, 30)), (r"CentOS Linux (release )?7", date(2024, 6, 30)),
    (r"CentOS Linux (release )?8", date(2021, 12, 31)),
    (r"Debian GNU/Linux 10\b", date(2024, 6, 30)), (r"Debian GNU/Linux 11\b", date(2026, 8, 31)),
]

# 정상 업무일 수도 있어 본인 확인이 필요한 일
CONFIRM_TAGS = ("계정 생성", "권한 그룹에 추가", "서비스 설치", "예약 작업 등록")
_ADDRESS = re.compile(r"\bIpAddress=([0-9A-Fa-f:.]+);| from ([0-9A-Fa-f:.]+)(?: |$)")


def _day(epoch: int) -> date:
    return datetime.fromtimestamp(epoch, KST).date()


def _time(epoch: Optional[int]) -> str:
    return datetime.fromtimestamp(epoch, KST).strftime("%Y-%m-%d %H:%M") if epoch else "없음"


def _login_findings(logs: sqlite3.Connection, start: int, end: int, names: dict) -> List[dict]:
    failures, breached, totals = Counter(), {}, Counter()
    for row in logs.execute(
            "SELECT agent_id, occurred_at, tag, message FROM logs WHERE occurred_at BETWEEN ? AND ? "
            "AND tag IN ('로그인 실패', '로그인') ORDER BY occurred_at, id", (start, end)):
        if row["agent_id"] not in names:
            continue
        # 메시지에는 공격자가 정한 계정 이름이 앞에 온다. 뒤에 있는 진짜 주소를 쓴다.
        found = _ADDRESS.findall(row["message"])
        source = (row["agent_id"], (found[-1][0] or found[-1][1]) if found else "")
        if row["tag"] == "로그인 실패":
            totals[row["agent_id"]] += 1
            failures[source] += 1
        elif source[1] and failures[source] >= GUESS_FAILURES and source not in breached:
            breached[source] = (row["occurred_at"], failures[source])
    result = [{
        "level": "긴급", "host": names[agent], "title": "여러 번 실패한 뒤 로그인 성공",
        "detail": f"{address}에서 {count}번 실패한 뒤 {_time(at)}에 로그인했습니다. 비밀번호를 알아냈을 수 있습니다.",
        "action": "접속한 사람을 확인하고, 모르는 접속이면 망에서 분리한 뒤 비밀번호를 바꾸세요."}
        for (agent, address), (at, count) in breached.items()]
    result += [{
        "level": "보통", "host": names[agent], "title": "로그인 실패가 많음", "detail": f"기간 중 {count:,}번 실패했습니다.",
        "action": "원격 접속을 허용할 주소를 제한하고, 비밀번호 대신 키나 2단계 인증을 쓰세요."}
        for agent, count in totals.items() if count >= MANY_FAILURES]
    return result


def _asset_findings(host: dict, now: int) -> List[dict]:
    result = []

    def add(level, title, detail, action):
        result.append({"level": level, "host": host["name"], "title": title, "detail": detail, "action": action})

    if host["last_log_at"] is None:
        add("높음", "로그가 보관되지 않음", "이 장비에서 받은 로그가 없습니다. 사고가 나도 원인을 찾기 어렵습니다.",
            "에이전트가 켜져 있는지, 로그 수집을 켰는지 확인하세요.")
    elif now - host["last_log_at"] > SILENT:
        add("높음", "로그가 끊김", f"마지막으로 받은 시각은 {_time(host['last_log_at'])}입니다.",
            "장비를 껐는지, 누군가 에이전트를 멈췄는지 확인하세요.")
    if host["collected_at"] is None:
        return result
    today = _day(now)
    for pattern, ends in OS_END:
        if not re.search(pattern, host["os_name"]):
            continue
        if ends < today:
            add("높음", "보안 업데이트가 끝난 운영체제", f"{host['os_name']}: {ends}에 무료 지원이 끝났습니다.",
                "새 버전으로 옮기세요. 유료 연장 지원을 쓰고 있다면 해당하지 않습니다.")
        elif ends - today <= EOL_NOTICE:
            add("보통", "곧 보안 업데이트가 끝나는 운영체제", f"{host['os_name']}: {ends}에 무료 지원이 끝납니다.",
                "옮길 일정을 정하세요.")
        break
    for port in sorted({p for p, _ in host["open_ports"]} & RISKY_PORTS.keys()):
        name, level = RISKY_PORTS[port]
        add(level, "외부 접속을 받을 수 있는 관리 포트", f"{port}번({name})이 다른 장비의 접속을 받습니다. 방화벽이 막는지는 확인하지 않았습니다.",
            "꼭 필요한 주소만 접속하도록 방화벽을 설정하세요.")
    return result


def build(conn: sqlite3.Connection, logs: sqlite3.Connection, start: int, end: int, now: int, integrity: dict) -> dict:
    """integrity는 logvault.verify의 결과. 기간과 관계없이 보관소 전체를 검사한 값이다."""
    if not start < end or end - start > MAX_DAYS * DAY:
        raise ValueError(f"기간은 1초 이상, {MAX_DAYS}일 이하로 정하세요.")
    # 끝나지 않은 기간이면 지금까지만 본다. 지난 기간의 보고서에서는 그 기간 끝을 기준으로 끊김을 판단한다.
    end = min(end, now)
    if start >= end:
        raise ValueError("아직 시작하지 않은 기간입니다.")
    received = {r["agent_id"]: r for r in logs.execute(
        "SELECT agent_id, MAX(received_at) AS last, SUM(count) AS total, "
        "COUNT(DISTINCT (received_at + 32400) / 86400) AS days FROM batches "
        "WHERE received_at BETWEEN ? AND ? GROUP BY agent_id", (start, end))}
    before = {r[0]: r[1] for r in logs.execute(
        "SELECT agent_id, MAX(received_at) FROM batches WHERE received_at <= ? GROUP BY agent_id", (end,))}
    overview = assets.overview(conn, before)
    enrolled = {r["agent_id"]: int(datetime.fromisoformat(r["enrolled_at"]).timestamp())
                for r in conn.execute("SELECT agent_id, enrolled_at FROM endpoints")}
    hosts = [h for h in overview["assets"] if enrolled[h["agent_id"]] <= end]
    names = {h["agent_id"]: h["name"] for h in hosts}

    findings = []
    if not integrity["ok"]:
        findings.append({"level": "긴급", "host": "로그 보관소", "title": "위변조 검사 실패", "detail": integrity["message"],
                         "action": "보관소 파일을 복사해 두고 누가 바꿨는지 조사하세요. 이 보고서의 로그 내용도 믿기 어렵습니다."})
    findings += _login_findings(logs, start, end, names)

    tags = defaultdict(Counter)
    for row in logs.execute("SELECT agent_id, tag, COUNT(*) AS n FROM logs WHERE occurred_at BETWEEN ? AND ? AND tag <> '' "
                            "GROUP BY agent_id, tag", (start, end)):
        if row["agent_id"] in names:
            tags[row["agent_id"]][row["tag"]] = row["n"]
    changes = {r["agent_id"]: r["n"] for r in conn.execute(
        "SELECT agent_id, COUNT(*) AS n FROM asset_changes WHERE found_at BETWEEN ? AND ? GROUP BY agent_id", (start, end))}

    for host in hosts:
        found = received.get(host["agent_id"])
        first_day = _day(max(start, enrolled[host["agent_id"]]))
        host["logs"] = found["total"] if found else 0
        host["days"] = found["days"] if found else 0
        host["expected_days"] = (_day(end) - first_day).days + 1
        host["changes"] = changes.get(host["agent_id"], 0)
        findings += _asset_findings(host, end)
        count = tags[host["agent_id"]]
        erased = count["로그 삭제"] + count["로그 초기화"]
        if erased:
            findings.append({"level": "긴급", "host": host["name"], "title": "로그 삭제 흔적", "detail": f"기간 중 {erased}번 발견했습니다.",
                             "action": "작업한 사람을 확인하세요. 공격자가 흔적을 지웠을 수 있습니다. 이미 받은 로그는 보관소에 남아 있습니다."})
        if count["의심 스크립트"]:
            findings.append({"level": "보통", "host": host["name"], "title": "의심 스크립트", "detail": f"Windows가 {count['의심 스크립트']}번 경고했습니다.",
                             "action": "관리 도구가 만든 것인지 사고 시간표에서 확인하세요."})
        confirm = ", ".join(f"{tag} {count[tag]}번" for tag in CONFIRM_TAGS if count[tag])
        if confirm:
            findings.append({"level": "보통", "host": host["name"], "title": "본인 확인이 필요한 변경", "detail": confirm,
                             "action": "담당자가 직접 한 작업인지 확인하세요."})

    for row in conn.execute(
            "SELECT agent_id, kind, severity, COUNT(*) AS n FROM endpoint_events WHERE occurred_at BETWEEN ? AND ? "
            "GROUP BY agent_id, kind, severity", (start, end)):
        if row["agent_id"] not in names:
            continue
        ransom, bad = row["kind"] == "ransomware", row["severity"] == "malicious"
        findings.append({
            "level": "긴급" if ransom else "높음" if bad else "보통", "host": names[row["agent_id"]],
            "title": "랜섬웨어 의심" if ransom else "악성 파일" if bad else "의심 파일", "detail": f"{row['n']}건 발견했습니다.",
            "action": "망에서 분리하고 백업을 확인하세요." if ransom else "사고 시간표에서 파일 위치를 확인하세요."})

    has_gateway = conn.execute("SELECT 1 FROM network_gateways WHERE revoked = 0 AND last_seen IS NOT NULL").fetchone() is not None
    unknown = [d for d in overview["unregistered"] if d["first_seen"] <= end and d["last_seen"] >= start]
    if unknown:
        findings.append({"level": "높음", "host": "내부망", "title": "등록하지 않은 장비", "detail": f"{len(unknown)}대: " + ", ".join(
            d["ip"] for d in unknown[:5]) + (" 등" if len(unknown) > 5 else ""), "action": "누구의 장비인지 확인하고 등록하거나 분리하세요."})

    findings.sort(key=lambda f: (LEVELS.index(f["level"]), f["host"], f["title"]))
    return {"start": start, "end": end, "made_at": now, "integrity": integrity, "hosts": hosts, "findings": findings,
            "has_gateway": has_gateway, "tags": {names[a]: dict(c) for a, c in tags.items()}}


_STYLE = """
@page { size: A4; margin: 16mm 14mm }
* { box-sizing: border-box }
body { font: 14px/1.6 "Malgun Gothic", "Apple SD Gothic Neo", "Noto Sans KR", sans-serif; color: #1c2733; background: #fff;
  max-width: 920px; margin: 0 auto; padding: 28px 20px }
h1 { font-size: 26px; margin: 0 0 4px } h2 { font-size: 18px; margin: 32px 0 8px; break-after: avoid }
p { margin: 6px 0 } .meta { color: #51606f }
.sample { border: 2px solid #9a5b00; color: #7a4700; padding: 8px 12px; font-weight: 700; margin-bottom: 18px }
.lead { font-size: 17px; font-weight: 700; margin: 18px 0 }
.scroll { overflow-x: auto }
table { width: 100%; border-collapse: collapse; font-size: 13px }
th, td { text-align: left; vertical-align: top; padding: 7px 8px; border-bottom: 1px solid #d5dce3; overflow-wrap: anywhere }
th { border-bottom: 2px solid #1c2733; white-space: nowrap } tr { break-inside: avoid }
td.n, th.n { text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap }
.level { white-space: nowrap; font-weight: 700 } .긴급 { color: #a31616 } .높음 { color: #8f4a00 } .보통 { color: #33475b }
ul { padding-left: 20px; margin: 6px 0 } .sign { height: 46px }
@media print { body { padding: 0; max-width: none; font-size: 11pt } table { font-size: 9.5pt } }
"""


def _table(heads: List[str], rows: List[List[str]], numbers=()) -> str:
    """칸의 내용은 이미 escape한 HTML이어야 한다."""
    def cells(tag, values):
        return "".join(f'<{tag}{" class=n" if i in numbers else ""}>{v}</{tag}>' for i, v in enumerate(values))
    return (f'<div class="scroll"><table><thead><tr>{cells("th", heads)}</tr></thead><tbody>'
            + "".join(f"<tr>{cells('td', r)}</tr>" for r in rows) + "</tbody></table></div>")


def render(data: dict, customer: str = "", sample: bool = False) -> str:
    e, hosts, findings = escape, data["hosts"], data["findings"]
    counts = Counter(f["level"] for f in findings)
    if not hosts:
        lead = "이 기간에 점검한 장비가 없습니다."
    elif findings:
        lead = f"장비 {len(hosts)}대에서 확인할 일 {len(findings)}건을 찾았습니다. (" + ", ".join(
            f"{level} {counts[level]}건" for level in LEVELS if counts[level]) + ")"
    else:
        lead = f"장비 {len(hosts)}대에서 점검 항목에 해당하는 문제를 찾지 못했습니다. 침해가 없었다는 뜻은 아닙니다."

    parts = [
        '<div class="sample">예시 보고서입니다. 회사, 장비, 숫자는 모두 가상입니다.</div>' if sample else "",
        f"<h1>서버 로그·자산 점검 보고서</h1><p class=meta>{e(customer) + ' · ' if customer else ''}"
        f"점검 기간 {_time(data['start'])} ~ {_time(data['end'])} · 작성 {_time(data['made_at'])}</p>",
        f'<p class="lead">{lead}</p>', "<h2>1. 확인할 일</h2>"]
    if findings:
        parts.append(_table(["등급", "장비", "발견한 것", "할 일", "조치 확인"], [
            [f'<span class="level {f["level"]}">{f["level"]}</span>', e(f["host"]), f"<b>{e(f['title'])}</b><br>{e(f['detail'])}",
             e(f["action"]), "&nbsp;"] for f in findings]))
    else:
        parts.append("<p>없습니다.</p>")
    parts.append("<p class=meta>긴급: 오늘 확인 · 높음: 이번 주에 조치 · 보통: 다음 점검 전까지 확인</p>")

    ok = data["integrity"]
    parts += ["<h2>2. 로그 보관</h2>",
              f"<p>위변조 검사: <b>{'정상' if ok['ok'] else '이상 발견'}</b>. {e(ok['message'])}</p>",
              _table(["장비", "로그가 온 날", "받은 로그", "마지막으로 받은 시각"], [
                  [e(h["name"]), f"{h['days']}일 / {h['expected_days']}일", f"{h['logs']:,}개", _time(h["last_log_at"])]
                  for h in hosts], numbers=(1, 2)),
              "<h2>3. 장비 현황</h2>",
              _table(["장비", "운영체제", "접속을 받는 포트", "프로그램", "변경"], [
                  [e(h["name"]), e(h["os_name"] or "수집 전"),
                   e(", ".join(str(p) for p in sorted({p for p, _ in h["open_ports"]})[:15]) or "-")
                   + (" 등" if len({p for p, _ in h["open_ports"]}) > 15 else ""),
                   f"{h['software_count']:,}개", f"{h['changes']:,}건"] for h in hosts], numbers=(3, 4)),
              "<p class=meta>운영체제, 포트, 프로그램은 기간 끝이 아니라 마지막으로 수집한 상태입니다.</p>",
              "<h2>4. 중요한 기록 수</h2>"]
    rows = [[e(name), e(tag), f"{n:,}번"] for name, found in sorted(data["tags"].items())
            for tag, n in sorted(found.items(), key=lambda x: -x[1])]
    parts.append(_table(["장비", "기록", "횟수"], rows, numbers=(2,)) if rows else "<p>없습니다.</p>")

    parts += ["<h2>5. 이 보고서의 범위</h2><ul>",
              "<li>에이전트를 설치한 장비의 운영체제 로그와 자산 정보만 점검했습니다. 웹사이트 취약점, 모의해킹, 소스 코드는 포함하지 않습니다.</li>",
              "<li>업무 프로그램 안의 개인정보 조회 기록은 모으지 않습니다. 개인정보 처리 시스템의 접속기록 보관 의무는 따로 이행해야 합니다.</li>",
              "" if data["has_gateway"] else "<li>게이트웨이가 없어 등록하지 않은 장비는 점검하지 않았습니다.</li>",
              "<li>설치된 프로그램의 알려진 취약점(CVE)은 대조하지 않았습니다.</li>",
              "<li>장비를 완전히 장악한 공격자는 로그를 꾸미거나 멈출 수 있습니다. 발견한 것이 없어도 안전을 보증하지 않습니다.</li>",
              "<li>법에서 정한 인증이나 평가를 대신하지 않습니다.</li></ul>",
              "<h2>확인</h2>", _table(["점검자", "고객 담당자", "확인한 날"], [['<div class="sign"></div>', "", ""]])]
    title = f"점검 보고서 {_day(data['end'])}"
    return (f'<!doctype html><html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">'
            f"<title>{title}</title><style>{_STYLE}</style></head><body>{''.join(parts)}</body></html>")
