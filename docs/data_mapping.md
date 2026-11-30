# 데이터 매핑: 원본 JSON → DB

- NVD: `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=…` → `data/raw/nvd/<CVE>.json`
- Ubuntu: `https://ubuntu.com/security/cves/<CVE>.json` → `data/raw/ubuntu/<CVE>.json`
- 수집 대상: `data/cve_list.csv` (15건), 수집 스크립트: `data/collect_cve.py`

NVD는 CVE의 설명·점수·공개일을, Ubuntu는 릴리스별 패키지 상태·수정 버전·USN·우선순위를 준다.
한 곳에서 다 받을 수 없어서 두 원본을 합친다. 아래 표의 각 행은 6단계 `load_db.py`의 코드와 1:1로 대응한다.

## vulnerabilities

| 원본 필드 경로 | 테이블.컬럼 | 변환 규칙 | 없을 때 |
|---|---|---|---|
| nvd: `vulnerabilities[0].cve.id` | `vulnerabilities.cve_id` | 그대로 (대문자 `CVE-YYYY-N…`) | (필수) |
| nvd: `cve.descriptions[lang=en].value` | `description` | 영어 설명 1개 | NULL |
| nvd: `cve.published` | `published_date` | `"2024-07-01T13:15:06.467"` → `2024-07-01` | NULL |
| nvd: `cve.metrics.cvssMetricV31` → `V30` → `V40` 순서, 같은 버전 안에서는 `type=Primary` 먼저 | `cvss_score` / `cvss_version` / `cvss_vector` | `cvssData.baseScore` / `.version` / `.vectorString` | ubuntu: `impact.baseMetricV3.cvssV3` → 그것도 없으면 **NULL** (0 아님) |
| (위에서 고른 것) | `cvss_source` | Primary → `NVD`, Secondary → `NVD-secondary`, Ubuntu → `Ubuntu` | NULL |
| ubuntu: `priority` | `ubuntu_priority` | ENUM 5개(`negligible`, `low`, `medium`, `high`, `critical`) 중 하나만 | 그 외 값(`untriaged` 등)은 NULL |
| (요청 URL) | `source_url` | NVD 요청 주소 | - |

## software

| 원본 | 테이블.컬럼 | 규칙 |
|---|---|---|
| ubuntu: `packages[].name` (소스 패키지) | `software.source_package` | `apache2`, `openssh` 두 개만 관리 |
| (고정값) | `software.name` | `apache2` → `Apache HTTP Server`, `openssh` → `OpenSSH` |

## cve_package_status

| 원본 필드 경로 | 테이블.컬럼 | 변환 규칙 | 없을 때 |
|---|---|---|---|
| ubuntu: `packages[].name` | `software_id` | `apache2` / `openssh`만, `software` 테이블에서 ID 조회 | 그 외 패키지(`openssh-ssh1` 등)는 건너뜀 |
| ubuntu: `packages[].statuses[].release_codename` | `ubuntu_release` | `noble` → `24.04`, `jammy` → `22.04` (CHECK `^[0-9]{2}[.][0-9]{2}$`) | 그 외 릴리스는 건너뜀 |
| ubuntu: `…statuses[].status` | `status` | ENUM 5개(`needed`, `released`, `not-affected`, `deferred`, `ignored`)만 | `needs-triage`, `DNE` 등은 건너뛰고 로그 |
| ubuntu: `…statuses[].description` | `fixed_version` | `status = released`일 때만 (다른 상태에서는 설명 문장이라 넣지 않음) | NULL |
| ubuntu: `notices[].id` (그 릴리스의 `release_packages`에 `is_source: true`이고 버전이 수정 버전과 같은 공지) | `usn_id` | 그대로 | NULL |
| (요청 URL) | `source_url` | Ubuntu CVE JSON 주소 | - |

## 정한 이유

- **CVSS 3.1을 먼저 고른 이유**: Ubuntu `cvss3`와 비교하기 쉽고, 수집한 15건 모두 3.1 점수가 있다. 4.0만 있는 CVE가 생기면 4.0 점수를 쓰고 `cvss_version`으로 구분한다. (팀 확정 필요)
- **Primary 우선**: NVD가 직접 매긴 점수를 우선하고, 없으면 등록 기관(CNA, Secondary) 점수를 쓴다. 어느 쪽인지 `cvss_source`에 남긴다.
- **없는 값은 NULL**: 0점은 "안전"으로 오해된다. 수정 버전이 없는데 지어내면 영향 판정이 틀린다.
- **코드명 → 번호**: 스키마의 CHECK 제약이 숫자 형식만 받는다(`noble`을 그대로 넣으면 오류 3819).
- **ENUM에 없는 상태값은 버림**: `needs-triage`(분류 전), `DNE`(그 릴리스에 패키지 없음)는 조치 대상이 아니다. 버린 목록은 `load_db.py` 실행 로그로 ①에게 전달한다.
- **원본 JSON 보관**: `data/raw/`를 커밋해서, API가 바뀌거나 막혀도 다시 적재할 수 있고 값의 근거를 보여줄 수 있다.

## 4단계에서 확인한 실제 데이터 (15건)

| 확인한 것 | 결과 |
|---|---|
| NVD CVSS 3.1이 Primary·Secondary 둘 다 있음 | 8건 → Primary 사용 (`cvss_source = NVD`) |
| NVD CVSS 3.1이 Secondary만 있음 | 7건 (CVE-2025-61984, CVE-2025-61985, CVE-2024-42516, CVE-2024-43204, CVE-2025-49812, CVE-2025-53020, CVE-2025-55753) → `NVD-secondary` |
| 고른 NVD 점수와 Ubuntu `cvss3`가 다름 | 2건: CVE-2026-3497 (NVD 7.5 / Ubuntu 8.2), CVE-2025-32728 (NVD 3.8 / Ubuntu 4.3) |
| 점수가 아예 없음 (NULL) | 0건 |
| 24.04(noble) 상태 | 15건 모두 `released`, 수정 버전 있음 |
| USN | 15건 모두 연결됨 |
| Ubuntu JSON 전체 status 값 | released 118, ignored 49, not-affected 38, needs-triage 7, needed 4 |
| 스키마 ENUM에 없는 값 | `needs-triage` (우리가 관리하지 않는 패키지·릴리스에만 있음) |
## 가상 데이터 (`data/generate_synthetic.py`)

실제 데이터(`software`, `vulnerabilities`, `cve_package_status`)는 건드리지 않고, 가상 데이터 테이블 5개(`staff`, `systems`, `installed_software`, `system_vulnerabilities`, `patch_history`)만 비우고 다시 만든다.

### 생성 규칙

1. **seed 고정** (`SEED = 42`, `AUTO_INCREMENT = 1`로 초기화): 누가 몇 번을 돌려도 같은 ID, 같은 데이터가 나온다. ②의 검증표와 ③의 화면 숫자가 팀원마다 같다.
2. **설치 버전은 지어내지 않는다**: `cve_package_status`(24.04)의 실제 `fixed_version` 중에서 고른다. 가장 오래된 버전은 영향받는 CVE가 많고, 가장 최신 버전은 released CVE의 영향을 받지 않는다.
3. **영향 판정은 Python에서**: `needed`면 영향 있음, `released`면 `Version(설치) < Version(수정)`일 때 영향 있음 (`python-debian`, 문자열 비교 금지). 영향받는 (서버, CVE)만 조치 건이 된다.
4. **모든 서버는 24.04**: 코드명이 아니라 번호로 넣는다.
5. **상태는 단계별로 UPDATE**: 처음엔 모두 `open`으로 등록(`updated_by = NULL`, 자동 탐지)하고, `in_progress → patched`처럼 한 단계씩 UPDATE한다. ①의 트리거가 단계마다 `patch_history`를 남긴다. UPDATE마다 `updated_by`를 같이 넣고, `patched`로 바꿀 때는 `patched_at`도 같이 넣는다.
6. **시나리오를 의도적으로 넣는다**: 기한을 넘긴 미해결 건, 완료율 0%·100% 서버, 같은 CVE가 여러 서버에 있는 경우, 담당자 없는 건(4건 중 1건), 상태가 여러 번 바뀐 건.

### 시연용 서버 (`--mode demo`)

| system_id | hostname | environment | apache2 | openssh | 시나리오 |
|---|---|---|---|---|---|
| 1 | web-prod-01 | prod | 2.4.58-1ubuntu8.1 (가장 오래된) | 1:9.6p1-3ubuntu13.3 (가장 오래된) | 상태 섞임 |
| 2 | web-prod-02 | prod | 2.4.58-1ubuntu8.1 (가장 오래된) | 1:9.6p1-3ubuntu13.15 (최신) | 상태 섞임 |
| 3 | web-stg-01 | staging | 2.4.58-1ubuntu8.10 (최신) | 1:9.6p1-3ubuntu13.3 (가장 오래된) | 상태 섞임 |
| 4 | db-prod-01 | prod | - | 1:9.6p1-3ubuntu13.3 (가장 오래된) | 모두 `open` (완료율 0%) |
| 5 | dev-01 | dev | - | 1:9.6p1-3ubuntu13.3 (가장 오래된) | 모두 `patched` (완료율 100%) |
| 6 | dev-02 | dev | 2.4.58-1ubuntu8.10 (최신) | 1:9.6p1-3ubuntu13.15 (최신) | 최신 버전이라 조치 건 없음 |

담당자 4명: 김보안(보안팀), 이서버(인프라팀), 박운영(운영팀), 최개발(개발팀). 이메일은 `example.com`.

### 시연 시나리오 결과 (③에게 전달, 실제 CVE 15건 기준)

`python data/load_db.py` → `python data/generate_synthetic.py --mode demo` 결과. seed가 고정되어 있어 누가 돌려도 같다. (기한은 실행한 날 기준 상대값이라 날짜는 바뀌지만 건수는 같다.)

| hostname | 조치 건 | patched | 미해결 | risk_accepted | 완료율 |
|---|---|---|---|---|---|
| web-prod-01 | 13 | 4 | 7 | 2 | 30.8% |
| web-prod-02 | 7 | 3 | 3 | 1 | 42.9% |
| web-stg-01 | 6 | 2 | 3 | 1 | 33.3% |
| db-prod-01 | 6 | 0 | 6 | 0 | **0.0%** |
| dev-01 | 6 | 6 | 0 | 0 | **100.0%** |
| dev-02 | 0 | 0 | 0 | 0 | NULL (최신 버전이라 영향 없음) |

- 전체 조치 건 38건, 이력(`patch_history`) 77행
- 기한을 넘긴 미해결 건 (`v_open_risks.is_overdue = 1`): 14건
- 담당자 없는 건: 9건, 이력이 3건 이상인 조치 건: 15건
- 여러 서버에 걸친 CVE: 13개
- 문제 #2 채점 조건 7개 모두 통과 (서버 6대, 이름, 환경별 대수, 24.04, apache2 4 / openssh 6, 지어낸 버전 0, 담당자 4명)