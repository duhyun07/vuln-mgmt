"""Ubuntu에서 noble(24.04) 상태가 released인 CVE 후보를 뽑아 본다. (후보 고르기용, 1회성)

실행: python data/list_candidates.py openssh
      python data/list_candidates.py apache2
"""
import sys

import requests

package = sys.argv[1] if len(sys.argv) > 1 else "openssh"
resp = requests.get(
    "https://ubuntu.com/security/cves.json",
    params={"package": package, "version": "noble", "status": "released",
            "limit": 20, "offset": 0},          # limit은 최대 20. 더 보려면 offset을 20, 40...으로
    headers={"User-Agent": "vuln-mgmt-student-project"},
    timeout=60,
)
resp.raise_for_status()
data = resp.json()
print(f"{package}: 전체 {data['total_results']}건 중 {len(data['cves'])}건")
print("cve_id\tpriority\tcvss3\tnoble 수정 버전")
for cve in data["cves"]:
    fixed = ""
    for pkg in cve["packages"]:
        if pkg["name"] != package:
            continue
        for st in pkg["statuses"]:
            if st["release_codename"] == "noble":
                fixed = st["description"]
    print(f"{cve['id']}\t{cve['priority']}\t{cve['cvss3']}\t{fixed}")
