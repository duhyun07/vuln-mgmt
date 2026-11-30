# 원본 vs DB 대조 결과

- 실행일: 2026-11-30, 대상: `data/cve_list.csv` 15건 (openssh 7, apache2 8)
- 환경: MySQL 8.0.46, `db/schema.sql`만 적재한 빈 DB → `python data/load_db.py` → `python data/validate_db.py`
- 방법: 원본 JSON(`data/raw/`)에서 `load_db.py`와 같은 규칙으로 다시 뽑은 값과 DB 값을 컬럼별로 비교 (CVSS는 Decimal로 맞춰 비교)
- 결과: **검사 15건, 문제 0건**. `load_db.py`를 두 번 실행해도 행 수 변화 없음 (software 2, vulnerabilities 15, cve_package_status 30)
- 검사 동작 확인: DB의 CVE-2024-40725 점수를 일부러 9.9로 바꾸면 `불일치 ['cvss_score']`, `문제 1건`으로 잡아냄 (확인 후 다시 적재해 원래대로 돌림)

| CVE | 패키지 | vulnerabilities | cve_package_status | CVSS (출처) | Ubuntu cvss3 | 24.04 수정 버전 | USN | 비고 |
|---|---|---|---|---|---|---|---|---|
| CVE-2024-6387 | openssh | 일치 | 일치 (2행) | 8.1 (NVD) | 8.1 | 1:9.6p1-3ubuntu13.3 | USN-6859-1 | Ubuntu priority high |
| CVE-2026-3497 | openssh | 일치 | 일치 (2행) | 7.5 (NVD) | 8.2 | 1:9.6p1-3ubuntu13.15 | USN-8090-1 | **NVD와 Ubuntu 점수 다름** → 규칙대로 NVD Primary 사용 |
| CVE-2025-26465 | openssh | 일치 | 일치 (2행) | 6.8 (NVD) | 6.8 | 1:9.6p1-3ubuntu13.8 | USN-7270-1 | |
| CVE-2025-26466 | openssh | 일치 | 일치 (2행) | 5.9 (NVD) | 5.9 | 1:9.6p1-3ubuntu13.8 | USN-7270-1 | 22.04는 not-affected |
| CVE-2025-32728 | openssh | 일치 | 일치 (2행) | 3.8 (NVD) | 4.3 | 1:9.6p1-3ubuntu13.11 | USN-7457-1 | **NVD와 Ubuntu 점수 다름** |
| CVE-2025-61984 | openssh | 일치 | 일치 (2행) | 3.6 (NVD-secondary) | 3.6 | 1:9.6p1-3ubuntu13.15 | USN-8090-1 | NVD 자체 점수 없음, 등록 기관 점수 |
| CVE-2025-61985 | openssh | 일치 | 일치 (2행) | 3.6 (NVD-secondary) | 3.6 | 1:9.6p1-3ubuntu13.15 | USN-8090-1 | NVD 자체 점수 없음 |
| CVE-2024-38476 | apache2 | 일치 | 일치 (2행) | 9.8 (NVD) | 9.8 | 2.4.58-1ubuntu8.2 | USN-6885-1 | 최고 점수 |
| CVE-2024-27316 | apache2 | 일치 | 일치 (2행) | 7.5 (NVD) | 7.5 | 2.4.58-1ubuntu8.1 | USN-6729-3 | 가장 오래된 수정 버전 |
| CVE-2024-42516 | apache2 | 일치 | 일치 (2행) | 7.5 (NVD-secondary) | 7.5 | 2.4.58-1ubuntu8.7 | USN-7639-1 | NVD 자체 점수 없음 |
| CVE-2024-43204 | apache2 | 일치 | 일치 (2행) | 7.5 (NVD-secondary) | 7.5 | 2.4.58-1ubuntu8.7 | USN-7639-1 | NVD 자체 점수 없음 |
| CVE-2025-49812 | apache2 | 일치 | 일치 (2행) | 7.4 (NVD-secondary) | 7.4 | 2.4.58-1ubuntu8.7 | USN-7639-1 | NVD 자체 점수 없음 |
| CVE-2025-53020 | apache2 | 일치 | 일치 (2행) | 7.5 (NVD-secondary) | 7.5 | 2.4.58-1ubuntu8.7 | USN-7639-1 | NVD 자체 점수 없음 |
| CVE-2024-40725 | apache2 | 일치 | 일치 (2행) | 5.3 (NVD) | 5.3 | 2.4.58-1ubuntu8.4 | USN-6902-1 | |
| CVE-2025-55753 | apache2 | 일치 | 일치 (2행) | 7.5 (NVD-secondary) | 7.5 | 2.4.58-1ubuntu8.10 | USN-7968-1 | Ubuntu priority low, 가장 최신 수정 버전 |

## 정리

- **CVSS 분포**: 9.8 / 8.1 / 7.5×7 / 7.4 / 6.8 / 5.9 / 5.3 / 3.8 / 3.6×2 (높음 9, 중간 3, 낮음 3)
- **출처**: NVD Primary 8건, NVD-secondary 7건, Ubuntu 대체 0건
- **출처별 점수 차이**: 2건 (CVE-2026-3497: NVD 7.5 / Ubuntu 8.2, CVE-2025-32728: NVD 3.8 / Ubuntu 4.3). 그래서 `cvss_source`를 함께 저장한다.
- **점수가 아예 없는 CVE (NULL)**: 이번 15건에는 없다. 24.04에서 `released`인 Apache·OpenSSH CVE 후보는 모두 NVD 또는 등록 기관 점수가 있었다. NULL 처리 코드는 `load_db.py`에 NVD → Ubuntu → NULL 순서로 들어 있다.
- **건너뛴 상태값**: 0건. `needs-triage`는 우리가 관리하지 않는 패키지·릴리스에만 있었다.
- **사람이 직접 웹 페이지와 대조한 CVE**: (3건 골라 Ubuntu·NVD 웹 페이지와 대조한 뒤 번호 기록)