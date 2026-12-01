# 사용 가이드

이 문서는 저장소를 처음 받은 사람이 **DB 실행 → 데이터 적재 → 앱 실행 → 테스트·검증**까지 따라 할 수 있도록 전체 사용 방법을 정리한다.
설계 이유는 [design_decisions.md](design_decisions.md), 컬럼 규격은 [db_dictionary.md](db_dictionary.md), 데이터 추출 규칙은 [data_mapping.md](data_mapping.md)를 본다.

명령은 모두 **저장소 루트**(`vuln-mgmt/`)에서 실행한다.

---

## 0. 한눈에 보기

```
            ┌───────────────── 데이터 준비 ─────────────────┐
cve_list.csv ─▶ collect_cve.py ─▶ data/raw/*.json ─▶ load_db.py ─▶ software / vulnerabilities / cve_package_status (실제 데이터)
                                                                          │
                                                   generate_synthetic.py ◀┘ ─▶ staff / systems / installed_software /
                                                   (load_dpkg.py, 선택)          system_vulnerabilities / patch_history (가상 데이터)
            └──────────────────────────────────────────────┘
                                   │
          MySQL 8.0 (Docker) ──────┼──▶ Streamlit 앱 (app/)      : 대시보드·검색·패치 관리·분석
                                   ├──▶ tests/run_tests.sh       : 무결성 제약 테스트
                                   └──▶ sql/*.py                 : 분석 쿼리 검증·성능 실험
```

데이터는 두 가지 상태 중 하나로 쓴다.

| 상태 | 내용 | 언제 쓰나 |
|---|---|---|
| **seed** (기본) | `db/seed.sql`의 가짜 데이터. 서버 3대, 가짜 CVE 5개(`CVE-0000-000x`), 조치 건 9건 | 무결성 테스트, SQL 자체 검증, 개발 |
| **demo** | 실제 CVE 15건 + `generate_synthetic.py --mode demo`의 가상 서버 6대, 조치 건 38건 | 시연, 앱 화면 확인 |

> 무결성 테스트(`tests/run_tests.sh`)와 `sql/validate_queries.py`는 **seed 상태**를 전제로 기대값이 정해져 있다. demo 데이터로 바꾼 뒤에는 결과가 달라진다.

---

## 1. 준비물

| 항목 | 버전·비고 |
|---|---|
| Docker + Docker Compose v2 | Windows/macOS는 Docker Desktop을 켜 둔다 |
| Python | 3.10 이상 권장 |
| bash | `tests/run_tests.sh` 실행용. Windows는 Git Bash 또는 WSL |
| 인터넷 | `collect_cve.py`, `list_candidates.py`를 다시 돌릴 때만 필요 (원본 JSON은 이미 저장소에 있음) |

---

## 2. 처음 한 번만 하는 설정

### 2-1. 접속 정보 파일 `.env` 만들기

```bash
cp .env.example .env
```

| 변수 | 기본값 | 설명 |
|---|---|---|
| `MYSQL_ROOT_PASSWORD` | `change_me_root` | root 비밀번호. 스키마 재적재·테스트에 사용 |
| `MYSQL_DATABASE` | `vuln_mgmt` | DB 이름 |
| `MYSQL_USER` / `MYSQL_PASSWORD` | `vuln_app` / `change_me_app` | 앱·스크립트가 쓰는 계정 |
| `MYSQL_PORT` | `3306` | 호스트에 열리는 포트. 이미 3306을 쓰는 MySQL이 있으면 `3307` 등으로 바꾼다 |
| `TZ` | `Asia/Seoul` | 컨테이너 시간대 (기한·기간 계산에 영향) |
| `MYSQL_HOST` | (없음 → `127.0.0.1`) | 다른 PC의 DB에 붙을 때만 추가 |

- `.env`는 `.gitignore`에 들어 있다. **커밋하지 않는다.**
- 비밀번호는 **DB를 처음 만들기 전에** 정한다. 볼륨이 만들어진 뒤 `.env`만 바꾸면 실제 DB 비밀번호와 어긋나 접속이 안 된다(→ [문제 해결](#10-문제-해결)).

### 2-2. Python 가상환경과 패키지

```bash
python -m venv .venv

# 가상환경 켜기
source .venv/bin/activate          # Linux / macOS / WSL / Git Bash
.venv\Scripts\activate             # Windows PowerShell·cmd

pip install -r requirements.txt          # 앱: streamlit, pymysql, pandas, python-dotenv, cryptography
pip install -r data/requirements.txt     # 데이터 스크립트: requests, python-debian 추가
```

`cryptography`는 MySQL 8.0 기본 인증 방식(`caching_sha2_password`)에 필요하다.

---

## 3. DB 실행·중지·초기화

### 3-1. 실행

```bash
docker compose up -d
docker compose ps        # STATUS가 (healthy)가 될 때까지 대기 (처음엔 20~30초)
```

볼륨이 비어 있는 **첫 실행**에서만 `db/schema.sql` → `db/seed.sql`이 자동으로 적재된다. 이때 DB는 **seed 상태**다.

### 3-2. 중지

```bash
docker compose stop       # 컨테이너만 멈춤 (데이터 유지)
docker compose down       # 컨테이너 삭제 (데이터는 볼륨에 유지)
docker compose down -v    # 컨테이너 + 볼륨 삭제 → 데이터 전부 삭제
```

### 3-3. seed 상태로 되돌리기 (데이터 전부 삭제)

`schema.sql`이나 `seed.sql`을 고쳤을 때, 또는 demo 데이터에서 seed로 돌아갈 때.

```bash
docker compose exec db sh -c \
  'mysql -uroot -p"$MYSQL_ROOT_PASSWORD" --default-character-set=utf8mb4 < /work/db/schema.sql &&
   mysql -uroot -p"$MYSQL_ROOT_PASSWORD" --default-character-set=utf8mb4 < /work/db/seed.sql'
```

또는 볼륨째 초기화: `docker compose down -v && docker compose up -d`

`schema.sql`은 테이블을 DROP 후 다시 만드므로 여러 번 실행해도 된다.

---

## 4. 데이터 적재

### 4-1. seed 데이터만 쓰기

추가 작업이 없다. 3-1의 첫 실행 또는 3-3으로 seed 상태가 된다.
기대값(서버별 완료율, `v_open_risks` 5건 등)은 [design_decisions.md §7](design_decisions.md#7-시드-데이터)에 있다.

### 4-2. 실제 CVE + 시연용 가상 데이터 (demo)

```bash
# ① 빈 스키마로 초기화 (seed의 가짜 CVE를 지운다)
docker compose exec db sh -c \
  'mysql -uroot -p"$MYSQL_ROOT_PASSWORD" --default-character-set=utf8mb4 < /work/db/schema.sql'

# ② 실제 데이터 적재: data/raw/의 JSON → software / vulnerabilities / cve_package_status
python data/load_db.py

# ③ (권장) 원본 JSON과 DB 값 대조
python data/validate_db.py

# ④ 가상 데이터 생성: 서버 6대, 담당자 4명, 조치 건, 이력
python data/generate_synthetic.py --mode demo
```

- ①을 빼먹으면 seed의 가짜 CVE(`CVE-0000-000x`)와 가짜 수정 버전(`...ubuntu8.99`)이 남아, `generate_synthetic.py`가 이것까지 실제 데이터로 읽는다. 그러면 [data_mapping.md](data_mapping.md)의 "시연 시나리오 결과" 표의 기대 결과(조치 건 38건, 이력 77행, 기한 초과 14건)와 숫자가 달라진다.
- `load_db.py`는 `ON DUPLICATE KEY UPDATE`로 적재하므로 여러 번 실행해도 안전하다.
- `generate_synthetic.py`는 **실행할 때마다 가상 데이터 테이블 5개를 비우고 다시 만든다.** 실제 데이터 3개 테이블은 건드리지 않는다. 앱에서 바꾼 상태·이력도 함께 지워진다.
- 난수 seed가 고정(`SEED = 42`)이라 누가 돌려도 같은 ID·건수가 나온다. 기한 날짜만 실행한 날 기준으로 바뀐다.

demo 서버 구성과 시나리오(완료율 0% 서버, 100% 서버, 영향 없는 최신 버전 서버 등)는 [data_mapping.md의 가상 데이터 절](data_mapping.md#가상-데이터-datagenerate_syntheticpy)을 본다.

### 4-3. 성능 실험용 대량 데이터 (bench)

```bash
python data/generate_synthetic.py --mode bench --servers 20000
```

- 서버 `bench-00001` …, 기본 3,000대. 실제 데이터(4-2의 ①~②)가 먼저 있어야 한다.
- 가상 데이터를 전부 지우고 새로 만든다. **팀이 같이 쓰는 DB에서는 실행하지 않는다.**

### 4-4. (선택) 실제 서버의 설치 버전 적재

Ubuntu 서버에서 설치 패키지 목록을 뽑는다.

```bash
dpkg-query -W -f='${db:Status-Abbrev}\t${Package}\t${source:Package}\t${Version}\n' \
  openssh-server openssh-client apache2 > dpkg_dev-02.tsv
```

그 파일을 저장소로 가져와 적재한다. `--hostname`의 서버는 `systems`에 이미 있어야 한다.

```bash
python data/load_dpkg.py --hostname dev-02 --file data/dpkg_dev-02.tsv
```

`ii`(정상 설치) 행만 읽고, 같은 소스 패키지(`openssh-server`, `openssh-client` → `openssh`)는 하나로 합친다. 예시 파일 `data/dpkg_dev-02.tsv`는 실제 Ubuntu 24.04 출력이다.

### 4-5. (선택) CVE 원본을 새로 수집하기

원본 JSON 15건은 `data/raw/nvd/`, `data/raw/ubuntu/`에 이미 커밋되어 있으므로 보통은 필요 없다. CVE를 추가·교체할 때만 한다.

```bash
# 후보 찾기: Ubuntu 24.04(noble)에서 released인 CVE 20건씩
python data/list_candidates.py openssh
python data/list_candidates.py apache2

# data/cve_list.csv에 행 추가 (cve_id,software,source_url,memo)

# 수집: 이미 받은 파일은 건너뛴다. NVD 요청 사이에 6초씩 쉬므로 15건에 2~3분
python data/collect_cve.py
```

실패한 CVE는 `data/raw/failed.csv`에 남는다. 수집 후 4-2의 ②~④를 다시 실행한다.

### 4-6. 버전 비교 데모

```bash
python data/version_demo.py
```

`2.4.58-1ubuntu8.9`와 `8.10`처럼 문자열 비교와 Debian 버전 비교의 결과가 다른 예를 보여준다. 영향 판정을 Python(`python-debian`)에서 하는 이유를 발표할 때 쓴다.

---

## 5. 웹 앱 (Streamlit)

### 5-1. 실행

```bash
docker compose up -d             # DB가 켜져 있어야 함
source .venv/bin/activate        # (Windows: .venv\Scripts\activate)
streamlit run app/main.py
```

브라우저에서 <http://localhost:8501>을 연다. 종료는 터미널에서 `Ctrl+C`.

앱은 저장소 루트의 `.env`를 읽어 `MYSQL_USER` 계정으로 접속한다(`app/db.py`).

### 5-2. 화면별 사용법

#### 대시보드 (첫 화면, `app/main.py`)

- 지표 5개: 서버 수, 서로 다른 CVE 수, 미해결 조치 건, 고위험 미해결(CVSS 7.0 이상), 기한 초과
- 서버별 패치 완료율 표와 막대 차트 (`v_system_patch_rate` 뷰)
- 조치 건이 없는 서버는 완료율이 빈칸(NULL)이다.
- 결과를 60초 동안 캐시한다. 스크립트로 DB를 바꾼 직후 숫자가 안 바뀌면 우측 상단 메뉴 → **Clear cache** 후 새로고침한다.

#### search — 취약점 검색 (`app/pages/1_search.py`)

| 필터 | 동작 |
|---|---|
| CVE 번호 | 일부만 입력해도 된다 (예: `2024-6`) |
| 소프트웨어 | 전체 / Apache HTTP Server / OpenSSH |
| CVSS 범위 | 0.0~10.0 슬라이더 |
| 조치 상태 | 여러 개 선택. 기본값 `open`, `in_progress` (미해결) |
| CVSS 점수가 없는 취약점도 포함 | 체크하면 점수가 NULL인 CVE도 나온다 |

결과는 CVSS 높은 순으로 정렬된다. **실행한 SQL 보기**를 펼치면 실제 SQL과 파라미터를 볼 수 있다. 입력값은 모두 파라미터로 넘겨 SQL Injection이 생기지 않는다.

#### patch — 패치 관리 (`app/pages/2_patch.py`)

1. 위쪽 표에서 바꿀 조치 건의 `sv_id`를 확인하고 **조치 건 (sv_id)** 에서 고른다. 아래에 현재 서버·CVE·상태가 표시된다.
2. 폼에서 입력한다.
   - **새 상태**: `open` → `in_progress` → `patched` / `risk_accepted`
   - **담당자**: 배정하거나 `(미배정)`으로 비운다
   - **변경하는 사람 (updated_by)**: 이력에 변경자로 기록된다
   - **비고**: 위험 수용 사유 등. 상태가 실제로 바뀔 때만 이력에 저장된다
3. **저장**을 누른다. 상태 변경과 비고 기록이 한 트랜잭션으로 처리된다.
4. 아래 **변경 이력** 표에 트리거가 남긴 이력(이전 상태 → 새 상태, 변경자, 시각, 비고)이 나온다.

- `patched`로 바꾸면 완료 시각(`patched_at`)이 자동으로 채워진다.
- 담당자만 바꾸고 상태는 그대로 두면 이력 행은 생기지 않는다.
- 제약 위반 시 화면에 오류가 표시되고 변경은 모두 취소된다.

#### analysis — 분석 (`app/pages/3_analysis.py`)

`sql/query_catalog.json`의 쿼리를 골라 실행한다. 파라미터 입력칸은 catalog 정의대로 자동으로 만들어진다.

| id | 질문 | 파라미터 |
|---|---|---|
| `q1_system_vulnerabilities` | Q1. 특정 서버의 취약점 | `hostname` |
| `q2_high_risk_open` | Q2. CVSS 기준 이상 미해결 조치 건 | `min_cvss` (0~10) |
| `q3_servers_with_open` | Q3-가. 미해결이 있는 서버 수 | 없음 |
| `q3_above_average_open` | Q3-나. 평균보다 미해결이 많은 서버 | 없음 |
| `q4_software_distribution` | Q4. Apache / OpenSSH 위험도 분포 | `ubuntu_release` (예: `24.04`) |
| `q5_overdue_open` | Q5. 기한을 넘긴 미해결 조치 건과 담당자 | `min_days_overdue` (1 이상) |
| `q6_system_patch_rate` | Q6. 서버별 패치 완료율 | 없음 |
| `q7_daily_patched` | Q7. 기간별 패치 완료 건수 | `from_date`, `to_date` (종료일 미포함) |
| `q5_overdue_submission` | 채점 #5. 기준일 이전 미해결 | `base_date` |
| `q6_unresolved_units` | 채점 #6-2. 미해결 집계 단위 비교 | 없음 |

- 날짜는 `YYYY-MM-DD` 형식으로 입력한다. 기본 날짜는 catalog 작성일 기준이라 결과가 비면 오늘 근처로 바꿔 본다.
- 결과에 이름(문자·날짜) 컬럼과 숫자 컬럼이 둘 다 있으면 막대 차트를 그린다. 숫자만 있는 집계 결과는 표만 나온다.
- `sql/query_catalog.json`이 없으면 `app/queries.py`의 `[임시]` 쿼리 2개가 대신 나온다.

---

## 6. 무결성 테스트

```bash
./tests/run_tests.sh
```

- 전제: DB가 `(healthy)`이고 **seed 상태**.
- `tests/integrity_tests.sql`의 각 블록을 `START TRANSACTION … ROLLBACK` 안에서 실행하므로 데이터가 바뀌지 않는다. 실행 후 데이터가 그대로인지도 자동으로 검사한다.
- 모두 통과하면 `총 23건: PASS 23, FAIL 0`이 출력되고 종료 코드 0, 하나라도 실패하면 1, `.env`·DB 연결 문제면 2.
- 다른 테스트 파일 지정: `./tests/run_tests.sh tests/다른파일.sql`

---

## 7. SQL 분석 검증·성능 실험 (sql/)

자세한 설명은 [sql/README.md](../sql/README.md)를 본다.

```bash
pip install pymysql python-dotenv cryptography      # requirements.txt로 이미 설치됐으면 생략

python -m json.tool sql/query_catalog.json           # catalog JSON 문법 확인
python sql/validate_queries.py --static              # DB 없이: catalog와 제출 SQL 일치 검사
python sql/validate_queries.py --output docs/validation_results.json   # seed DB에서 기대값 검증
```

- `validate_queries.py`(DB 검증)는 **seed 상태**에서 실행한다. 실험 데이터는 ROLLBACK된다.
- `sql/analysis_queries.sql`은 MySQL Workbench나 DBeaver에서 열어 스크립트 전체를 실행한다 (MySQL 8.0.18 이상).

성능 실험은 **전용 로컬 DB에서만** 한다. 아래 생성기는 서버 20,000대와 조치 40,000건을 COMMIT한다.

```bash
python sql/prepare_benchmark.py --servers 20000 --seed 20261129
python sql/performance_experiment.py --repeat 20       # 결과: docs/performance.md, docs/benchmark/*.json
```

실험 인덱스(`idx_sqlbench_due_status`, `idx_sqlbench_status_due`)는 끝나면 자동으로 지운다. 중간에 강제 종료했다면 `SHOW INDEX FROM system_vulnerabilities;`로 남았는지 확인한다.
4-3의 `generate_synthetic.py --mode bench` 데이터로 `sql/benchmark.py`를 다시 돌려 측정값을 갱신할 수도 있다.

---

## 8. DB에 직접 접속하기

| 항목 | 값 |
|---|---|
| host | `127.0.0.1` (컨테이너끼리는 `db`) |
| port | `.env`의 `MYSQL_PORT` (기본 `3306`) |
| database | `vuln_mgmt` |
| user / password | `.env`의 `MYSQL_USER` / `MYSQL_PASSWORD` |

```bash
# 앱 계정으로 mysql 셸
docker compose exec db sh -c 'mysql -u"$MYSQL_USER" -p"$MYSQL_PASSWORD" vuln_mgmt'

# root로 한 줄 실행
docker compose exec db sh -c 'mysql -uroot -p"$MYSQL_ROOT_PASSWORD" vuln_mgmt -e "SELECT COUNT(*) FROM systems"'
```

자주 보는 뷰:

```sql
SELECT * FROM v_open_risks;          -- 미해결 조치 건 (open, in_progress), is_overdue 포함
SELECT * FROM v_system_patch_rate;   -- 서버별 조치 현황과 완료율
```

Workbench·DBeaver로 접속할 때도 위 표의 값을 쓴다.

---

## 9. 데이터를 직접 바꿀 때 지킬 규칙

스크립트나 SQL로 데이터를 직접 바꿀 때는 아래를 지킨다. 전체 목록은 [README.md](../README.md)의 "팀 공통 규칙"에 있다.

1. `system_vulnerabilities.status`를 바꿀 때는 **같은 UPDATE 문에서 `updated_by`도 SET**한다. 트리거가 이 값을 `patch_history.changed_by`로 기록한다. 자동 스크립트는 `NULL`.
2. `patched`로 바꿀 때는 `patched_at`도 함께 넣는다 (없으면 CHECK 오류 3819).
3. `patch_history`에는 직접 INSERT하지 않는다 (트리거 전용).
4. CVSS 점수가 없으면 0이 아니라 NULL로 넣는다.
5. 설치되지 않은 소프트웨어의 취약점은 조치 건으로 넣을 수 없다 (복합 FK, 오류 1452).
6. 설치 버전 갱신은 DELETE+INSERT가 아니라 UPDATE로 한다.

```sql
UPDATE system_vulnerabilities
   SET status = 'patched', patched_at = NOW(), updated_by = 1
 WHERE sv_id = 3;
```

앱·스크립트에서 만날 수 있는 MySQL 오류 코드는 [db_dictionary.md](db_dictionary.md#mysql-오류-코드-앱에서-처리할-것)에 정리되어 있다.

---

## 10. 문제 해결

| 증상 | 원인 | 해결 |
|---|---|---|
| `Can't connect to MySQL server on '127.0.0.1'` | DB 컨테이너가 꺼져 있거나 아직 시작 중 | `docker compose up -d` 후 `docker compose ps`에서 `(healthy)` 확인 |
| `failed to connect to the docker API` / `Cannot connect to the Docker daemon` | Docker Desktop이 꺼져 있음 | Docker Desktop 실행 후 재시도 |
| `Access denied for user ...` | 볼륨을 만든 뒤 `.env` 비밀번호를 바꿈 | `.env`를 원래 값으로 되돌리거나 `docker compose down -v && docker compose up -d` (데이터 삭제) |
| `port is already allocated` / 3306 충돌 | PC에 다른 MySQL이 실행 중 | `.env`의 `MYSQL_PORT=3307`로 바꾸고 `docker compose up -d` |
| `.env 파일이 없습니다` (run_tests.sh) | `.env` 미생성 | `cp .env.example .env` |
| `cryptography package is required` | 패키지 누락 | `pip install -r requirements.txt` |
| `ModuleNotFoundError: debian` / `requests` | 데이터 스크립트 패키지 누락 | `pip install -r data/requirements.txt` |
| `...의 released 데이터가 없어요. load_db.py를 먼저 실행하세요.` | 실제 데이터 미적재 | `python data/load_db.py` 먼저 실행 |
| demo 결과 숫자가 문서와 다름 | seed의 가짜 CVE가 남아 있음 | 4-2의 ①(schema.sql만 재적재)부터 다시 |
| `systems에 dev-02가 없어요.` (load_dpkg.py) | 해당 서버가 없음 | demo 데이터 생성 후 실행하거나 `--hostname` 확인 |
| 테스트가 FAIL / validate_queries 기대값 불일치 | seed 상태가 아님 | 3-3으로 seed 재적재 후 다시 실행 |
| schema.sql을 고쳤는데 반영 안 됨 | 자동 적재는 볼륨이 빌 때 한 번만 실행 | 3-3의 재적재 명령 |
| 앱 숫자가 안 바뀜 | Streamlit 캐시 (60초) | 메뉴 → Clear cache 또는 잠시 후 새로고침 |
| 분석 화면 결과가 비어 있음 | 날짜 파라미터가 데이터 범위 밖 | 날짜를 오늘 근처로 변경 |
| `streamlit: command not found` | 가상환경이 꺼져 있음 | 2-2의 가상환경 켜기 |

---

## 11. 명령어 요약

```bash
# 처음 한 번
cp .env.example .env
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt -r data/requirements.txt

# 매번
docker compose up -d
source .venv/bin/activate
streamlit run app/main.py                       # http://localhost:8501

# seed 상태에서 검증
./tests/run_tests.sh
python sql/validate_queries.py --static

# demo 데이터로 전환
docker compose exec db sh -c 'mysql -uroot -p"$MYSQL_ROOT_PASSWORD" --default-character-set=utf8mb4 < /work/db/schema.sql'
python data/load_db.py
python data/validate_db.py
python data/generate_synthetic.py --mode demo

# seed로 복귀
docker compose down -v && docker compose up -d
```
