"""원본 JSON에서 다시 뽑은 값과 DB에 들어간 값을 비교한다.

실행: python data/validate_db.py
출력: CVE별 일치/불일치. 결과를 docs/data_validation.md 표에 옮겨 적는다.
"""
import csv
from decimal import Decimal

from load_db import (DATA_DIR, RAW_DIR, connect, extract_package_status,
                     extract_vulnerability)

VULN_COLUMNS = ["cve_id", "description", "published_date", "cvss_score", "cvss_version",
                "cvss_vector", "cvss_source", "ubuntu_priority", "source_url"]


def same(a, b):
    """DB의 Decimal(9.8)과 JSON의 float(9.8)처럼 타입만 다른 경우는 같다고 본다."""
    if isinstance(a, Decimal) or isinstance(b, Decimal):
        return a is not None and b is not None and Decimal(str(a)) == Decimal(str(b))
    return a == b


def main():
    with open(DATA_DIR / "cve_list.csv", encoding="utf-8") as f:
        cve_ids = [r["cve_id"].strip() for r in csv.DictReader(f)]

    conn = connect()
    problems = 0
    with conn.cursor() as cur:
        cur.execute("SELECT source_package, software_id FROM software")
        software_ids = dict(cur.fetchall())

        for cve_id in cve_ids:
            if not (RAW_DIR / "nvd" / f"{cve_id}.json").exists():
                print(f"{cve_id}: 원본 없음 (수집 실패)")
                problems += 1
                continue

            expected = extract_vulnerability(cve_id)
            cur.execute(f"SELECT {', '.join(VULN_COLUMNS)} FROM vulnerabilities WHERE cve_id = %s", (cve_id,))
            actual = cur.fetchone()
            if actual is None:
                print(f"{cve_id}: DB에 없음")
                problems += 1
                continue

            diffs = [col for col, e, a in zip(VULN_COLUMNS, expected, actual)
                     if not (e is None and a is None) and not same(e, a)]

            expected_cps = sorted(extract_package_status(cve_id, software_ids, []))
            cur.execute(
                "SELECT cve_id, software_id, ubuntu_release, status, fixed_version, usn_id, source_url "
                "FROM cve_package_status WHERE cve_id = %s ORDER BY software_id, ubuntu_release",
                (cve_id,))
            actual_cps = sorted(cur.fetchall())
            if expected_cps != actual_cps:
                diffs.append("cve_package_status")

            score = actual[3] if actual[3] is not None else "NULL"
            print(f"{cve_id}: {'일치' if not diffs else '불일치 ' + str(diffs)}"
                  f" (cvss {score} {actual[6] or ''}, 패키지 상태 {len(actual_cps)}행)")
            problems += bool(diffs)
    conn.close()
    print(f"검사 {len(cve_ids)}건, 문제 {problems}건")


if __name__ == "__main__":
    main()
