# SQL 분석·성능 제출물 (담당 ②)

팀 저장소 `duhyun07/vuln-mgmt`에 복사할 파일이다. db/, app/, data/, tests/ 및 원본 docker-compose.yml은 수정하지 않았다.

## 파일

| 파일 | 용도 |
|---|---|
| analysis_queries.sql | Q1~Q7 + Q3 확장 + 제출용 보조 쿼리, 총 SELECT 10개 |
| query_catalog.json | 앱용 10개 쿼리, named binding `%(name)s`, version=1 |
| q05.sql | 채점 #5, positional `%s` 기준일 1개 |
| q06_rate.sql / q06_units.sql | 채점 #6, 파라미터 없음 |
| q07.sql | 채점 #7 평균 초과 서버. 분석 Q7과 번호가 다름 |
| validate_queries.py | seed·뷰·경계값 자체 검증, 실험 데이터 ROLLBACK |
| benchmark.py | 워밍업 제외 반복 측정, EXPLAIN 및 ANALYZE 원문 JSON 저장 |
| prepare_benchmark.py | ④ 생성기가 없는 동안 쓸 전용 가짜 대량 데이터. seed의 가짜 CVE만 재사용 |
| performance_experiment.py | 실험 인덱스 2종을 차례로 생성/측정/제거, performance.md 생성 |
| sql_support.py | .env DB 연결/JSON 출력 공통 코드 |

## 기본 실행

레포 루트에서 `.env.example`을 `.env`로 복사하고 팀의 접속 정보를 넣는다. `.env`는 제출/커밋하지 않는다. 호스트 기본값은 127.0.0.1이며 필요하면 환경 변수 MYSQL_HOST를 지정한다.

```powershell
python -m pip install pymysql python-dotenv cryptography
python -m json.tool sql/query_catalog.json
python sql/validate_queries.py --static
python sql/validate_queries.py --output docs/validation_results.json
```

seed 검증은 원본 seed 9건이 있는 개발 DB에서 실행한다. 대량 데이터 적재 전에 먼저 실행한다. `analysis_queries.sql`은 Workbench 또는 DBeaver에서 열고 스크립트 전체 실행한다. MySQL 8.0.18 이상(EXPLAIN ANALYZE 지원)이 필요하다.

## 성능 재현 (전용 로컬 실험 DB)

아래 생성기는 서버 20,000대와 가짜 조치 40,000건을 **추가하고 COMMIT**한다. 팀 공유 DB에서 실행하지 않는다. 이미 생성한 DB에서 다시 실행하면 중단한다. 현재 제출물의 측정은 이 작업 전용 Docker 컨테이너에서 진행했다.

```powershell
python sql/prepare_benchmark.py --servers 20000 --seed 20261129
python sql/performance_experiment.py --repeat 20
```

이 스크립트는 기본 FK/UNIQUE 인덱스를 유지하고 추가 인덱스만 바꾼다. DDL은 트랜잭션 롤백 대상이 아니므로 finally에서 실험 인덱스를 제거한다. 프로세스를 강제 종료하면 아래 이름의 인덱스가 남았는지 `SHOW INDEX`로 확인한다.

```sql
SHOW INDEX FROM system_vulnerabilities;
-- 실험 인덱스 이름: idx_sqlbench_due_status, idx_sqlbench_status_due
```

④의 `data/generate_synthetic.py`가 추가되면 그 데이터에서 `benchmark.py`를 다시 실행해 제출 측정값을 갱신할 수 있다. 공식 생성기와 이 대체 생성기의 데이터 규모/분포는 다르다.

## 앱 담당자에게 전달

catalog의 SELECT 한 문장을 PyMySQL `cursor.execute(sql, params)`로 실행한다. SET 문이나 문자열 보간을 붙이지 않는다. params가 없는 경우 None을 전달해도 된다. 날짜 기본값은 이 패키지 작성일 기준이므로 화면 초기값을 오늘 기준으로 새로 설정한다. `q7_daily_patched`의 종료일은 미포함이다. `min_days_overdue`는 1 이상, min_cvss는 0~10, 시작일 < 종료일인지 앱에서 검증한다.

주요 id는 `q1_system_vulnerabilities`, `q2_high_risk_open`, `q3_servers_with_open`, `q3_above_average_open`, `q4_software_distribution`, `q5_overdue_open`, `q6_system_patch_rate`, `q7_daily_patched`이다. 채점 규격을 그대로 비교할 수 있도록 `q5_overdue_submission`, `q6_unresolved_units`도 포함했다. 드롭다운에 보조 2개를 표시할지는 앱 담당자가 결정하면 된다.

Q5 상세 쿼리와 #5 제출 쿼리는 컬럼 수가 달라 별도 id를 사용한다. #5 제출 파일은 catalog 쿼리의 named 파라미터를 positional `%s`로 바꾼 문장이다. #6과 #7 제출문은 catalog와 동일하다. `validate_queries.py --static`이 SQL 일치를 검사한다.

## 남은 공식 확인

현재 저장소에 judge/와 데이터 담당자의 생성기, 앱 catalog 실행기가 없다. 공식 채점기 확보 후 `python judge/judge.py 5`, `6`, `7`을 실행하고 실제 결과를 docs/query_validation.md에 추가한다. 자체 검증을 공식 채점 통과로 기록하지 않는다.

GitHub push/PR은 수행하지 않았다. 파일을 복사한 뒤 feature/sql-analysis-performance 같은 작업 브랜치에서 검토·커밋하면 된다.
