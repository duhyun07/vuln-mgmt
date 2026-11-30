# 분석 쿼리 검증표

- 실행일: 2026-11-29 (Asia/Seoul)
- DB: 이 작업 전용 Docker MySQL. 정확한 버전은 `validation_results.json` 참조.
- 기준 데이터: 저장소 원본 `db/schema.sql` + `db/seed.sql`. CVE/점수/서버/담당자는 개발용 가짜 데이터다.
- 명령: `python sql/validate_queries.py --output docs/validation_results.json`
- 결과: seed 쿼리 10개, 뷰 교차 검증과 경계값 실험 통과. 실험 INSERT는 ROLLBACK했다.
- 공식 채점: **미실행**. 확인한 저장소 main에는 `judge/`가 없다. 자체 검증 통과를 공식 채점 통과로 표시하지 않는다.

## 1. 제출 파일과 공식 채점 상태

| 문제 | 제출 파일 | 자체 검증 | 공식 채점 |
|---|---|---|---|
| #5 기한 초과 | sql/q05.sql | seed·날짜/NULL/상태 경계 통과 | 채점기 확보 후 실행 필요 |
| #6 완료율 | sql/q06_rate.sql | seed·0건 서버·risk_accepted 통과 | 채점기 확보 후 실행 필요 |
| #6 집계 단위 | sql/q06_units.sql | seed 5/5/2 확인 | 채점기 확보 후 실행 필요 |
| #7 평균 초과 서버 | sql/q07.sql | 0건 서버 포함 평균과 Python 계산 일치 | 채점기 확보 후 실행 필요 |

채점기를 받으면 레포 루트에서 아래를 실행하고 실제 출력만 이 문서에 추가한다.

```powershell
python judge/judge.py 5
python judge/judge.py 6
python judge/judge.py 7
```

## 2. 자체 검증 실제 출력

```text
seed 10개 쿼리 예상값 및 DB 뷰 2개 교차 검증 PASS
Q4 릴리스 연결 0건: CVE/위험도/미산정 모두 0, 평균 NULL PASS
0건 서버 0/0/NULL 및 risk_accepted 분모 포함 PASS
Q3/#7 0건 서버 포함 평균과 Python 정수 비교 기준 일치 PASS
Q5 오늘 기한/NULL 기한/완료/위험수용 제외, 과거 미해결만 포함 PASS
Q7 시작일 자정 포함 / 종료일 자정 제외 PASS
NOT IN / NOT EXISTS / NULL 제외 NOT IN: 0 / 1 / 1 PASS
실험 후 ROLLBACK: seed 9건/이력 건수 유지, 실험 서버 없음 PASS
미실행: 현재 저장소에 judge/ 없음
```

원시 결과와 컬럼별 값은 [validation_results.json](validation_results.json)에 보관했다.

## 3. seed 손 계산 근거

| 질문 | 기댓값 | 손 계산 근거 |
|---|---|---|
| Q1 web-prod-01 취약점 | 4행 | sv1~4. 점수 9.8 → 7.5 → 5.3 → NULL |
| Q2 CVSS 7.0 이상 미해결 | 2행 | sv1(9.8, open), sv2(7.5, in_progress). NULL 점수는 비교 제외 |
| Q3-가 미해결 서버 수 | 2대 | 미해결 sv1/2/3/4는 web-prod-01, sv7은 web-prod-02 |
| Q3-나 평균 초과 | web-prod-01 4건 | 모든 서버의 미해결은 4,1,0. 평균 5/3≈1.667. 4만 평균 초과 |
| Q4 Apache | 3종, 평균 6.47 | 24.04 CVSS 9.8,5.3,4.3. (9.8+5.3+4.3)/3=6.466… |
| Q4 OpenSSH | 2종, 평균 7.50, 미산정 1 | 7.5와 NULL. AVG는 NULL을 분모에서도 제외 |
| Q5 기한 초과 | 2행, 10일/3일 | sv1,sv2만 과거 기한+미해결. sv5는 완료, NULL 기한 제외 |
| Q6 완료율 | web-prod-01 0.0%, web-prod-02 33.3%, dev-01 100.0% | 각 서버 patched/total = 0/4,1/3,2/2. 위험수용도 전체 분모에 포함 |
| Q7 최근 30일 완료 | 3일 각각 1건 | sv5는 6일 전, sv8은 2일 전, sv9는 1일 전 완료 |
| 전체 상태 집계 | 9건/5종/3대 | 모든 상태를 포함한 조치 건/CVE/서버 |
| #6-2 미해결 집계 | 5건/5종/2대 | sv1/2/3/4/7은 각각 다른 CVE이며 서버는 두 대 |

이 기댓값은 seed를 적재한 당일 검증 기준이다. DB를 며칠간 유지하면 CURDATE() 기반 결과는 달라질 수 있다.

## 4. 구현 중 확인한 가이드 차이와 보완

실패 이력을 지어내지 않고, 문서 검토에서 발견해 구현에 반영한 사항을 기록한다.

| 항목 | 가이드 예시의 주의점 | 최종 구현 |
|---|---|---|
| 평균 분모 | SQL 가이드 Q3 뼈대는 미해결 있는 서버만 평균 | 문제 #7 정의에 맞춰 systems 기준 LEFT JOIN, 0건 포함 |
| Q4 연결 0건 | SUM(v.cvss_score IS NULL)은 LEFT JOIN의 빈 행도 미산정 1건으로 셀 수 있음 | cps.cve_id IS NOT NULL일 때만 미산정 CVE 집계 |
| Q6 0건 서버 | SUM(조건)만 쓰면 NULL 가능 | CASE ELSE 0으로 patched_count=0, NULLIF로 완료율=NULL |
| #5 출력 규격 | Q5 상세 화면은 7컬럼, 문제 #5는 3컬럼 | catalog에 상세/제출용 SELECT를 각각 등록 |
| 번호 | 분석 Q7은 일별 완료, 채점 #7은 평균 초과 | q07.sql은 q3_above_average_open과 동일 SQL |
| 정렬 | 날짜 동률일 때 결과가 흔들릴 수 있음 | #5 due_date,hostname,cve_id / #7 건수 DESC,hostname |

## 5. 경계값 검증 범위와 한계

0건 서버, 미산정 점수, 없는 릴리스, 오늘/과거/NULL 기한, patched/risk_accepted 제외, 시작·종료 자정 경계를 확인했다. JOIN과 상관 서브쿼리는 성능 측정 시 반환값 전체의 해시가 같은지 확인했다. 공식 숨은 테스트와 앱 `run_query()` 연동은 아직 실행하지 못했다. 현재 `app/queries.py`는 빈 파일이므로 앱 담당자가 catalog를 읽는 코드를 연결해야 한다.
