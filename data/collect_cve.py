"""NVD와 Ubuntu에서 CVE 원본 JSON을 받아 data/raw/에 저장한다.

실행: python data/collect_cve.py
입력: data/cve_list.csv   (cve_id, software, source_url, memo)
출력: data/raw/nvd/<CVE>.json, data/raw/ubuntu/<CVE>.json, data/raw/failed.csv
"""
import csv
import json
import time
from pathlib import Path

import requests

DATA_DIR = Path(__file__).resolve().parent
RAW_DIR = DATA_DIR / "raw"

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
UBUNTU_URL = "https://ubuntu.com/security/cves/{cve_id}.json"

SLEEP_SECONDS = 6        # API 키 없이 NVD를 쓸 때 요청 사이 간격 (넉넉하게)
MAX_RETRY = 3            # 실패하면 몇 번까지 다시 시도할지
HEADERS = {"User-Agent": "vuln-mgmt-student-project"}


def fetch_json(url, params=None):
    """URL에서 JSON을 받는다. 실패하면 MAX_RETRY번까지 간격을 늘려 가며 다시 시도한다."""
    for attempt in range(1, MAX_RETRY + 1):
        try:
            resp = requests.get(url, params=params, headers=HEADERS, timeout=60)
            if resp.status_code == 200:
                return resp.json()
            print(f"  HTTP {resp.status_code} (시도 {attempt}/{MAX_RETRY})")
        except requests.RequestException as e:
            print(f"  요청 오류: {e} (시도 {attempt}/{MAX_RETRY})")
        time.sleep(SLEEP_SECONDS * attempt)   # 6초 → 12초 → 18초
    return None


def save_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)


def collect_one(cve_id):
    """CVE 1건을 NVD, Ubuntu에서 받아 저장한다. 둘 다 성공하면 True."""
    ok = True

    nvd_path = RAW_DIR / "nvd" / f"{cve_id}.json"
    if nvd_path.exists():
        print("  NVD: 이미 있음, 건너뜀")
    else:
        data = fetch_json(NVD_URL, params={"cveId": cve_id})
        if data and data.get("totalResults", 0) > 0:
            save_json(nvd_path, data)
            print("  NVD: 저장")
        else:
            print("  NVD: 실패 또는 결과 없음")
            ok = False
        time.sleep(SLEEP_SECONDS)

    ubuntu_path = RAW_DIR / "ubuntu" / f"{cve_id}.json"
    if ubuntu_path.exists():
        print("  Ubuntu: 이미 있음, 건너뜀")
    else:
        data = fetch_json(UBUNTU_URL.format(cve_id=cve_id))
        if data and data.get("id") == cve_id:
            save_json(ubuntu_path, data)
            print("  Ubuntu: 저장")
        else:
            print("  Ubuntu: 실패 또는 결과 없음")
            ok = False
        time.sleep(1)

    return ok


def main():
    with open(DATA_DIR / "cve_list.csv", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))

    failed = []
    for i, row in enumerate(rows, start=1):
        cve_id = row["cve_id"].strip()
        print(f"[{i}/{len(rows)}] {cve_id}")
        if not collect_one(cve_id):
            failed.append(cve_id)

    # 실패한 CVE는 파일로 남긴다. 다시 실행하면 이미 받은 파일은 건너뛰므로 실패한 것만 재시도된다.
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    with open(RAW_DIR / "failed.csv", "w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f, lineterminator="\n")
        writer.writerow(["cve_id"])
        for cve_id in failed:
            writer.writerow([cve_id])

    print(f"완료: 성공 {len(rows) - len(failed)}건, 실패 {len(failed)}건")
    if failed:
        print("실패 목록: data/raw/failed.csv")


if __name__ == "__main__":
    main()
