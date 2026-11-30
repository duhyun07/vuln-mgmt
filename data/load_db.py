"""data/raw/의 원본 JSON에서 값을 뽑아 DB에 적재한다. 여러 번 실행해도 안전하다.

실행: python data/load_db.py
적재 순서(FK 때문): software → vulnerabilities → cve_package_status
추출 규칙: docs/data_mapping.md 표를 그대로 구현한다.
"""
import csv
import json
import os
from datetime import datetime
from pathlib import Path

import pymysql
from dotenv import load_dotenv

DATA_DIR = Path(__file__).resolve().parent
RAW_DIR = DATA_DIR / "raw"
load_dotenv(DATA_DIR.parent / ".env")

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}"
UBUNTU_URL = "https://ubuntu.com/security/cves/{cve_id}.json"

# software 테이블에 넣을 값 (source_package → 표시 이름)
SOFTWARE = {"apache2": "Apache HTTP Server", "openssh": "OpenSSH"}

# Ubuntu 코드명 → 릴리스 번호 (DB에는 번호만 넣는다)
RELEASES = {"noble": "24.04", "jammy": "22.04"}

# DB의 cve_package_status.status ENUM에 있는 값만 적재한다.
# Ubuntu JSON에는 DNE(해당 릴리스에 패키지 없음), needs-triage 같은 값도 있는데 건너뛰고 로그를 남긴다.
ALLOWED_STATUS = {"needed", "released", "not-affected", "deferred", "ignored"}
ALLOWED_PRIORITY = {"negligible", "low", "medium", "high", "critical"}

# CVSS를 고르는 순서: 3.1 → 3.0 → 4.0. 같은 버전 안에서는 NVD(Primary)를 먼저.
CVSS_KEYS = ["cvssMetricV31", "cvssMetricV30", "cvssMetricV40"]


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


def load_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def pick_cvss(metrics):
    """NVD metrics에서 CVSS 하나를 고른다. 없으면 None."""
    for key in CVSS_KEYS:
        candidates = metrics.get(key, [])
        if not candidates:
            continue
        # Primary(NVD가 직접 매긴 점수)를 먼저, 없으면 첫 번째(Secondary, CNA가 매긴 점수)
        primary = [m for m in candidates if m.get("type") == "Primary"]
        chosen = primary[0] if primary else candidates[0]
        data = chosen.get("cvssData", {})
        return {
            "score": data.get("baseScore"),
            "version": data.get("version"),
            "vector": data.get("vectorString"),
            "source": "NVD" if chosen.get("type") == "Primary" else "NVD-secondary",
        }
    return None


def extract_vulnerability(cve_id):
    """원본 JSON 2개에서 vulnerabilities 1행을 만든다."""
    nvd = load_json(RAW_DIR / "nvd" / f"{cve_id}.json")
    ubuntu = load_json(RAW_DIR / "ubuntu" / f"{cve_id}.json")
    cve = nvd["vulnerabilities"][0]["cve"]

    # 영어 설명 하나
    description = None
    for d in cve.get("descriptions", []):
        if d.get("lang") == "en":
            description = d.get("value")
            break

    # "2024-07-01T13:15:06.467" → date(2024, 7, 1)
    published = cve.get("published")
    published_date = datetime.fromisoformat(published).date() if published else None

    cvss = pick_cvss(cve.get("metrics", {}))
    if cvss is None:
        # NVD에 점수가 없으면 Ubuntu의 CVSS 3 점수를 쓴다. 그것도 없으면 전부 None(NULL).
        v3 = (ubuntu.get("impact") or {}).get("baseMetricV3", {}).get("cvssV3", {})
        if v3.get("baseScore") is not None:
            cvss = {"score": v3.get("baseScore"), "version": v3.get("version"),
                    "vector": v3.get("vectorString"), "source": "Ubuntu"}
        else:
            cvss = {"score": None, "version": None, "vector": None, "source": None}

    priority = ubuntu.get("priority")
    if priority not in ALLOWED_PRIORITY:
        priority = None   # untriaged 등은 NULL

    return (cve_id, description, published_date, cvss["score"], cvss["version"],
            cvss["vector"], cvss["source"], priority, NVD_URL.format(cve_id=cve_id))


def find_usn(ubuntu, codename, package, fixed_version):
    """수정 버전이 들어 있는 USN 번호를 찾는다. 없으면 None."""
    for notice in ubuntu.get("notices", []):
        for pkg in notice.get("release_packages", {}).get(codename, []):
            if pkg.get("is_source") and pkg.get("name") == package and pkg.get("version") == fixed_version:
                return notice.get("id")
    return None


def extract_package_status(cve_id, software_ids, skipped):
    """Ubuntu JSON에서 cve_package_status 행 목록을 만든다."""
    ubuntu = load_json(RAW_DIR / "ubuntu" / f"{cve_id}.json")
    rows = []
    for pkg in ubuntu.get("packages", []):
        package = pkg.get("name")
        if package not in software_ids:
            continue   # openssh-ssh1처럼 우리가 관리하지 않는 패키지
        for st in pkg.get("statuses", []):
            codename = st.get("release_codename")
            if codename not in RELEASES:
                continue
            status = st.get("status")
            if status not in ALLOWED_STATUS:
                skipped.append((cve_id, package, codename, status))
                continue
            fixed_version = st.get("description") if status == "released" else None
            usn_id = find_usn(ubuntu, codename, package, fixed_version) if fixed_version else None
            rows.append((cve_id, software_ids[package], RELEASES[codename], status,
                         fixed_version, usn_id, UBUNTU_URL.format(cve_id=cve_id)))
    return rows


def main():
    with open(DATA_DIR / "cve_list.csv", encoding="utf-8") as f:
        cve_ids = [r["cve_id"].strip() for r in csv.DictReader(f)]
    # 원본 파일이 둘 다 있는 CVE만 적재
    cve_ids = [c for c in cve_ids
               if (RAW_DIR / "nvd" / f"{c}.json").exists() and (RAW_DIR / "ubuntu" / f"{c}.json").exists()]

    conn = connect()
    try:
        with conn.cursor() as cur:
            # 1) software
            cur.executemany(
                "INSERT INTO software (name, source_package) VALUES (%s, %s) AS new "
                "ON DUPLICATE KEY UPDATE name = new.name",
                [(name, pkg) for pkg, name in SOFTWARE.items()],
            )
            cur.execute("SELECT source_package, software_id FROM software")
            software_ids = dict(cur.fetchall())

            # 2) vulnerabilities
            vuln_rows = [extract_vulnerability(c) for c in cve_ids]
            cur.executemany(
                """INSERT INTO vulnerabilities
                   (cve_id, description, published_date, cvss_score, cvss_version,
                    cvss_vector, cvss_source, ubuntu_priority, source_url)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s) AS new
                   ON DUPLICATE KEY UPDATE
                     description = new.description, published_date = new.published_date,
                     cvss_score = new.cvss_score, cvss_version = new.cvss_version,
                     cvss_vector = new.cvss_vector, cvss_source = new.cvss_source,
                     ubuntu_priority = new.ubuntu_priority, source_url = new.source_url""",
                vuln_rows,
            )

            # 3) cve_package_status
            skipped = []
            cps_rows = []
            for c in cve_ids:
                cps_rows.extend(extract_package_status(c, software_ids, skipped))
            cur.executemany(
                """INSERT INTO cve_package_status
                   (cve_id, software_id, ubuntu_release, status, fixed_version, usn_id, source_url)
                   VALUES (%s, %s, %s, %s, %s, %s, %s) AS new
                   ON DUPLICATE KEY UPDATE
                     status = new.status, fixed_version = new.fixed_version,
                     usn_id = new.usn_id, source_url = new.source_url""",
                cps_rows,
            )
        conn.commit()   # 세 테이블을 한 트랜잭션으로: 중간에 실패하면 아무것도 안 들어간다
        print(f"software {len(software_ids)}건, vulnerabilities {len(vuln_rows)}건, "
              f"cve_package_status {len(cps_rows)}건 적재")
        for s in skipped:
            print("  건너뜀 (ENUM에 없는 상태):", s)
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


if __name__ == "__main__":
    main()
