#!/usr/bin/env python3
"""백신 에이전트를 배포할 때 함께 넣을 오픈소스 고지문을 만든다. 배포할 운영체제에서 실행한다.
    python installer/third_party_notices.py THIRD_PARTY_NOTICES.txt
라이선스 원문을 찾지 못한 패키지가 있으면 목록을 표시하고 실패로 끝난다.
"""
import json, pathlib, subprocess, sys
from collections import defaultdict

host = next(l.split()[1] for l in subprocess.check_output(["rustc", "-vV"], text=True).splitlines() if l.startswith("host:"))
meta = json.loads(subprocess.check_output(
    ["cargo", "metadata", "--locked", "--format-version", "1", "--filter-platform", host], encoding="utf-8"))
nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
root = next(p["id"] for p in meta["packages"] if p["name"] == "endpoint-agent")
used, todo = set(), [root]
while todo:                                     # 시험용과 빌드용 의존성은 배포 파일에 들어가지 않는다
    current = todo.pop()
    if current not in used:
        used.add(current)
        todo += [d["pkg"] for d in nodes[current]["deps"] if any(k["kind"] is None for k in d["dep_kinds"])]

texts, missing, lines = defaultdict(list), [], []
for p in sorted((p for p in meta["packages"] if p["id"] in used - {root}), key=lambda p: p["name"]):
    label = f"{p['name']} {p['version']}"
    lines.append(f"{label}  [{p['license'] or '표시 없음'}]  {p['repository'] or ''}")
    folder = pathlib.Path(p["manifest_path"]).parent
    files = [f for f in folder.iterdir() if f.is_file() and f.name.upper().startswith(("LICENSE", "LICENCE", "COPYING", "NOTICE", "COPYRIGHT", "UNLICENSE"))]
    for f in files:
        texts[f.read_text(encoding="utf-8", errors="replace").strip()].append(label)
    if not files:
        missing.append(f"{label}  [{p['license']}]")
with open(sys.argv[1], "w", encoding="utf-8") as out:
    out.write(f"이 프로그램은 다음 오픈소스를 사용합니다. ({host})\n\n" + "\n".join(lines))
    for text, users in texts.items():
        out.write("\n\n" + "=" * 78 + "\n" + ", ".join(users) + "\n" + "-" * 78 + "\n" + text)
    out.write("\n")
print(f"패키지 {len(lines)}개, 라이선스 원문 {len(texts)}종")
if missing:
    sys.exit("원문이 없는 패키지입니다. 저장소에서 확인해 고지문에 더하세요:\n  " + "\n  ".join(missing))
