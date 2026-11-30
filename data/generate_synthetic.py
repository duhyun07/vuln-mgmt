"""가상 데이터(서버, 설치 패키지, 담당자, 조치 건, 이력)를 만든다.

실행:
  python data/generate_synthetic.py --mode demo                  # 시연용: 서버 6대, 시나리오 포함
  python data/generate_synthetic.py --mode bench --servers 20000 # 성능용: 서버 수천~수만 대

전제: load_db.py로 실제 데이터(software, vulnerabilities, cve_package_status)를 먼저 적재해 둔다.
주의: 실행할 때마다 가상 데이터 테이블 5개를 비우고 다시 만든다. 실제 데이터 테이블은 건드리지 않는다.
규칙: docs/data_mapping.md의 "가상 데이터" 절.
"""
import argparse
import os
import random
from datetime import date, datetime, timedelta
from pathlib import Path

import pymysql
from debian.debian_support import Version
from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parent.parent / ".env")

SEED = 42
RELEASE = "24.04"

STAFF = [   # 가상 담당자
    (1, "김보안", "보안팀", "kim.security@example.com"),
    (2, "이서버", "인프라팀", "lee.infra@example.com"),
    (3, "박운영", "운영팀", "park.ops@example.com"),
    (4, "최개발", "개발팀", "choi.dev@example.com"),
]


def connect():
    return pymysql.connect(
        host=os.getenv("MYSQL_HOST", "127.0.0.1"),
        port=int(os.getenv("MYSQL_PORT", "3306")),
        user=os.getenv("MYSQL_USER"),
        password=os.getenv("MYSQL_PASSWORD"),
        database=os.getenv("MYSQL_DATABASE", "vuln_mgmt"),
        charset="utf8mb4",
        autocommit=False,
    )


def load_real_data(cur):
    """실제 데이터에서 소프트웨어별 CVE 목록과 버전 후보를 읽는다."""
    cur.execute("SELECT software_id, source_package FROM software")
    software = dict(cur.fetchall())

    cur.execute(
        "SELECT cve_id, software_id, status, fixed_version FROM cve_package_status "
        "WHERE ubuntu_release = %s AND status IN ('released', 'needed') "
        "ORDER BY cve_id, software_id",          # 순서 고정: 누가 돌려도 같은 데이터
        (RELEASE,),
    )
    cves = {sid: [] for sid in software}
    versions = {sid: set() for sid in software}
    for cve_id, sid, status, fixed in cur.fetchall():
        cves[sid].append((cve_id, status, fixed))
        if fixed:
            versions[sid].add(fixed)

    # 설치 버전은 지어내지 않고, 수집한 실제 수정 버전 중에서 고른다. 오래된 순으로 정렬.
    versions = {sid: sorted(v, key=Version) for sid, v in versions.items()}
    for sid, v in versions.items():
        if not v:
            raise SystemExit(f"{software[sid]}의 released 데이터가 없어요. load_db.py를 먼저 실행하세요.")
    return software, cves, versions


def is_affected(installed, status, fixed):
    """설치 버전이 이 CVE의 영향을 받는지. 문자열 비교가 아니라 Debian 버전 비교를 쓴다."""
    if status == "needed":          # 아직 수정 버전이 없음 → 설치된 버전은 모두 영향
        return True
    return Version(installed) < Version(fixed)


def reset_synthetic(conn):
    """가상 데이터 테이블만 비운다. FK 때문에 자식 테이블부터 지운다."""
    with conn.cursor() as cur:
        cur.execute("DELETE FROM system_vulnerabilities")   # patch_history는 CASCADE로 같이 지워짐
        cur.execute("DELETE FROM installed_software")
        cur.execute("DELETE FROM systems")
        cur.execute("DELETE FROM staff")
    conn.commit()
    with conn.cursor() as cur:
        for table in ("system_vulnerabilities", "patch_history", "systems", "staff"):
            cur.execute(f"ALTER TABLE {table} AUTO_INCREMENT = 1")   # 누가 돌려도 같은 ID가 나오게


def make_demo(conn, software, cves, versions):
    rng = random.Random(SEED)
    sid = {pkg: s for s, pkg in software.items()}      # 'apache2' → software_id
    old = {s: v[0] for s, v in versions.items()}       # 가장 오래된 버전 → 영향받는 CVE가 많음
    new = {s: v[-1] for s, v in versions.items()}      # 가장 최신 버전 → released CVE에는 영향 없음
    a, o = sid["apache2"], sid["openssh"]

    # (system_id, hostname, environment, {software_id: 설치 버전}, 시나리오)
    servers = [
        (1, "web-prod-01", "prod",    {a: old[a], o: old[o]}, "mixed"),
        (2, "web-prod-02", "prod",    {a: old[a], o: new[o]}, "mixed"),
        (3, "web-stg-01",  "staging", {a: new[a], o: old[o]}, "mixed"),
        (4, "db-prod-01",  "prod",    {o: old[o]},            "all_open"),     # 완료율 0%
        (5, "dev-01",      "dev",     {o: old[o]},            "all_patched"),  # 완료율 100%
        (6, "dev-02",      "dev",     {a: new[a], o: new[o]}, "mixed"),
    ]
    mixed_cycle = ["open", "in_progress", "patched", "risk_accepted", "open", "patched"]
    today = date.today()
    now = datetime.now().replace(microsecond=0)

    with conn.cursor() as cur:
        cur.executemany("INSERT INTO staff (staff_id, name, team, email) VALUES (%s, %s, %s, %s)", STAFF)
        cur.executemany(
            "INSERT INTO systems (system_id, hostname, ubuntu_release, environment) VALUES (%s, %s, %s, %s)",
            [(s[0], s[1], RELEASE, s[2]) for s in servers],
        )
        cur.executemany(
            "INSERT INTO installed_software (system_id, software_id, installed_version) VALUES (%s, %s, %s)",
            [(s[0], soft, ver) for s in servers for soft, ver in s[3].items()],
        )

        plans = []   # (sv 행, 최종 상태, 담당자)
        n = 0
        for system_id, hostname, env, installed, scenario in servers:
            for soft, ver in installed.items():
                for cve_id, status, fixed in cves[soft]:
                    if not is_affected(ver, status, fixed):
                        continue
                    n += 1
                    if scenario == "all_open":
                        final = "open"
                    elif scenario == "all_patched":
                        final = "patched"
                    else:
                        final = mixed_cycle[n % len(mixed_cycle)]
                    assignee = None if n % 4 == 0 else STAFF[n % len(STAFF)][0]   # 4건 중 1건은 담당자 없음
                    detected = now - timedelta(days=rng.randint(10, 40))
                    due = detected.date() + timedelta(days=rng.choice([7, 14, 30]))
                    if final == "open" and n % 3 == 0:
                        due = today - timedelta(days=rng.randint(1, 10))          # 기한 초과 미해결 건
                    plans.append(((system_id, cve_id, soft, assignee, due, detected), final, assignee))

        # 1) 모두 open으로 등록 (자동 탐지가 등록했다고 보고 updated_by = NULL) → INSERT 트리거가 이력 1건씩
        sv_ids = []
        for row, final, assignee in plans:
            cur.execute(
                "INSERT INTO system_vulnerabilities "
                "(system_id, cve_id, software_id, status, assignee_id, due_date, detected_at, updated_by) "
                "VALUES (%s, %s, %s, 'open', %s, %s, %s, NULL)",
                row,
            )
            sv_ids.append(cur.lastrowid)

        # 2) 최종 상태까지 단계별로 UPDATE → UPDATE 트리거가 단계마다 이력을 남긴다 (updated_by 반드시 함께)
        for sv_id, (row, final, assignee) in zip(sv_ids, plans):
            actor = assignee or 1
            steps = {"open": [], "in_progress": ["in_progress"], "patched": ["in_progress", "patched"],
                     "risk_accepted": ["risk_accepted"]}[final]
            for step in steps:
                if step == "patched":
                    cur.execute(
                        "UPDATE system_vulnerabilities SET status = 'patched', patched_at = %s, updated_by = %s "
                        "WHERE sv_id = %s",
                        (now - timedelta(days=rng.randint(0, 9)), actor, sv_id),
                    )
                else:
                    cur.execute(
                        "UPDATE system_vulnerabilities SET status = %s, updated_by = %s WHERE sv_id = %s",
                        (step, actor, sv_id),
                    )
    conn.commit()
    print(f"demo: 서버 {len(servers)}대, 담당자 {len(STAFF)}명, 조치 건 {len(plans)}건")


def make_bench(conn, software, cves, versions, n_servers, batch=1000):
    rng = random.Random(SEED)
    now = datetime.now().replace(microsecond=0)
    statuses = ["open", "in_progress", "patched", "risk_accepted"]
    old_weights = [3, 2, 90, 5]     # 탐지된 지 60일 넘은 건의 상태 비율(%)
    new_weights = [50, 25, 25, 0]   # 최근 60일 안에 탐지된 건의 상태 비율(%)

    with conn.cursor() as cur:
        cur.executemany("INSERT INTO staff (staff_id, name, team, email) VALUES (%s, %s, %s, %s)", STAFF)
    conn.commit()

    total_sv = 0
    for start in range(1, n_servers + 1, batch):
        ids = range(start, min(start + batch, n_servers + 1))
        systems, installed, sv_rows = [], [], []
        for system_id in ids:
            env = rng.choice(["prod", "prod", "staging", "dev"])
            systems.append((system_id, f"bench-{system_id:05d}", RELEASE, env))
            for soft in sorted(software):
                ver = rng.choice(versions[soft])
                installed.append((system_id, soft, ver))
                for cve_id, status, fixed in cves[soft]:
                    if not is_affected(ver, status, fixed):
                        continue
                    detected = now - timedelta(days=rng.randint(1, 365))
                    # 실제 운영처럼: 오래된 건은 대부분 끝났고, 최근 60일 안에 탐지된 건이 주로 미해결
                    weights = old_weights if (now - detected).days > 60 else new_weights
                    final = rng.choices(statuses, weights)[0]
                    due = detected.date() + timedelta(days=rng.choice([7, 14, 30, 60]))
                    # 패치 시각이 미래가 되지 않게 지금 시각을 넘지 않도록 자른다
                    patched_at = (min(detected + timedelta(days=rng.randint(1, 30)), now)
                                  if final == "patched" else None)
                    assignee = rng.choice([None, 1, 2, 3, 4])
                    sv_rows.append((system_id, cve_id, soft, final, assignee, due, detected, patched_at))

        with conn.cursor() as cur:
            # executemany + 단순 INSERT ... VALUES → PyMySQL이 여러 행 INSERT 한 문장으로 묶어서 보낸다 (빠름)
            cur.executemany(
                "INSERT INTO systems (system_id, hostname, ubuntu_release, environment) VALUES (%s, %s, %s, %s)",
                systems)
            cur.executemany(
                "INSERT INTO installed_software (system_id, software_id, installed_version) VALUES (%s, %s, %s)",
                installed)
            cur.executemany(
                "INSERT INTO system_vulnerabilities "
                "(system_id, cve_id, software_id, status, assignee_id, due_date, detected_at, patched_at) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
                sv_rows)
        conn.commit()   # 배치마다 커밋: 중간에 멈춰도 앞부분은 남고, 트랜잭션이 너무 커지지 않는다
        total_sv += len(sv_rows)
        print(f"  서버 {ids[-1]}/{n_servers}대 적재")

    print(f"bench: 서버 {n_servers}대, 조치 건 {total_sv}건")


def main():
    parser = argparse.ArgumentParser(description="가상 데이터 생성")
    parser.add_argument("--mode", choices=["demo", "bench"], required=True)
    parser.add_argument("--servers", type=int, default=3000, help="bench 모드 서버 수")
    args = parser.parse_args()

    random.seed(SEED)
    conn = connect()
    try:
        with conn.cursor() as cur:
            software, cves, versions = load_real_data(cur)
        reset_synthetic(conn)
        if args.mode == "demo":
            make_demo(conn, software, cves, versions)
        else:
            make_bench(conn, software, cves, versions, args.servers)
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


if __name__ == "__main__":
    main()
