# 쿼리 성능 분석

![실제 측정 비교](benchmark/performance_summary.svg)

## 측정 조건

- 실행일: 2026-11-29. MySQL 8.0.46 (Docker), Windows-10-10.0.26200-SP0 / Python 3.10.8.
- 서버 20,003대, system_vulnerabilities 40,009행. 개발 seed 9건 + 전용 가짜 대량 데이터 40,000건.
- 생성: `python sql/prepare_benchmark.py --servers 20000 --seed 20261129`. 실제 CVE 수집 데이터가 아님.
- 상태 분포: {'open': 4266, 'in_progress': 2038, 'patched': 32190, 'risk_accepted': 1515}.
- 각 SQL 최초 1회 워밍업 제외 후 20회 실행. execute + fetchall의 클라이언트 경과 시간(ms).
- COUNT 결과 1행과 서버 목록 반환은 반환량이 다르므로 서로 직접 비교하지 않는다.
- 같은 PC/데이터/기준일, before → (due_date,status) → (status,due_date). 캐시는 유지하며 쿼리 캐시를 강제 초기화하지 않았다.
- 각 반복 결과와 조건 전후 결과를 SHA-256으로 대조. JOIN과 상관 서브쿼리는 전체 반환값이 일치했다.
- 기본 PK/UNIQUE/FK 인덱스는 유지. 실험 인덱스는 각 측정 뒤 제거. schema.sql 수정 없음.
- 원시 결과·20회 표본·EXPLAIN/EXPLAIN ANALYZE: [before](benchmark/before.json), [역순](benchmark/due-status.json), [정순](benchmark/status-due.json).

## 1. 인덱스 전후와 컬럼 순서

| SQL | 추가 인덱스 | 평균(ms) | 최소(ms) | 최대(ms) | 표준편차(ms) | before/현재 |
|---|---|---:|---:|---:|---:|---:|
| overdue_count | before | 5.889 | 5.412 | 6.952 | 0.376 | 1.00배 |
| join_group | before | 116.391 | 107.806 | 127.159 | 5.653 | 1.00배 |
| correlated | before | 67.955 | 61.828 | 75.784 | 3.640 | 1.00배 |
| overdue_detail | before | 25.061 | 22.144 | 30.116 | 2.203 | 1.00배 |
| overdue_count | due-status | 3.056 | 2.805 | 3.567 | 0.188 | 1.93배 |
| join_group | due-status | 117.408 | 110.253 | 125.765 | 3.391 | 0.99배 |
| correlated | due-status | 68.565 | 63.396 | 78.037 | 4.394 | 0.99배 |
| overdue_detail | due-status | 24.851 | 22.553 | 29.566 | 2.072 | 1.01배 |
| overdue_count | status-due | 1.364 | 1.139 | 1.887 | 0.204 | 4.32배 |
| join_group | status-due | 116.368 | 110.392 | 125.159 | 3.759 | 1.00배 |
| correlated | status-due | 68.517 | 64.912 | 76.399 | 2.801 | 0.99배 |
| overdue_detail | status-due | 17.979 | 17.068 | 20.321 | 0.885 | 1.39배 |

## 2. 측정한 SQL과 같은 실행 계획

`rows`는 옵티마이저 추정치이며 실제 읽은 행 수와 다르다. actual time/rows/loops는 아래 ANALYZE 원문에서 확인한다.
COUNT와 상세 목록은 다른 쿼리이므로 별도로 기록한다. 정렬이 남으면 filesort가 없어졌다고 해석하지 않는다.

| SQL | 조건 | table | type | key | rows(추정) | Extra |
|---|---|---|---|---|---:|---|
| overdue_count | before | sv | ALL | None | 39996 | Using where |
| join_group | before | s | index | uq_systems_hostname | 20024 | Using index; Using temporary; Using filesort |
| join_group | before | sv | ref | fk_sv_installed_software | 1 | Using where |
| correlated | before | s | index | PRIMARY | 20024 | None |
| correlated | before | sv | ref | fk_sv_installed_software | 1 | Using where |
| overdue_detail | before | sv | ALL | None | 39996 | Using where; Using temporary; Using filesort |
| overdue_detail | before | s | eq_ref | PRIMARY | 1 | None |
| overdue_count | due-status | sv | range | idx_sqlbench_due_status | 19468 | Using where; Using index |
| join_group | due-status | s | index | uq_systems_hostname | 20024 | Using index; Using temporary; Using filesort |
| join_group | due-status | sv | ref | fk_sv_installed_software | 1 | Using where |
| correlated | due-status | s | index | PRIMARY | 20024 | None |
| correlated | due-status | sv | ref | fk_sv_installed_software | 1 | Using where |
| overdue_detail | due-status | sv | ALL | None | 38936 | Using where; Using temporary; Using filesort |
| overdue_detail | due-status | s | eq_ref | PRIMARY | 1 | None |
| overdue_count | status-due | sv | range | idx_sqlbench_status_due | 2806 | Using where; Using index |
| join_group | status-due | s | index | uq_systems_hostname | 20024 | Using index; Using temporary; Using filesort |
| join_group | status-due | sv | ref | uq_sv_system_cve | 1 | Using where |
| correlated | status-due | s | index | PRIMARY | 20024 | None |
| correlated | status-due | sv | ref | uq_sv_system_cve | 1 | Using where |
| overdue_detail | status-due | sv | range | idx_sqlbench_status_due | 2806 | Using index condition; Using temporary; Using filesort |
| overdue_detail | status-due | s | eq_ref | PRIMARY | 1 | None |

## 3. JOIN + GROUP BY와 상관 서브쿼리

| 조건 | JOIN(ms) | 상관 서브쿼리(ms) | 전체 결과 일치 |
|---|---:|---:|---|
| before | 116.391 | 67.955 | 예 (20,003행 전체) |
| due-status | 117.408 | 68.565 | 예 (20,003행 전체) |
| status-due | 116.368 | 68.517 | 예 (20,003행 전체) |

반환 순서를 system_id로 통일해 결과를 비교했다. 모든 서버를 반환하므로 결과 전송·Python 객체 변환 시간도 포함된다.
이 비교에서는 ORDER BY 비용도 포함되어 있다. 실행 계획과 반환량을 함께 보고 이 환경에서의 결과로 한정한다.

## 4. NOT IN과 NULL

seed 검증에서 미배정 assignee_id(NULL)가 있고, 담당 건 없는 담당자를 트랜잭션 안에서 추가했다.

| 방식 | 반환 담당자 수 |
|---|---:|
| NOT IN | 0 |
| NOT EXISTS | 1 |
| NOT IN + 서브쿼리 IS NOT NULL | 1 |

실험 후 ROLLBACK. [검증 원시 결과](validation_results.json)에 기록했다. NULL 비교는 UNKNOWN이므로 NOT IN 원본은 의도와 다른 결과를 낸다.

## 5. 결론 및 DB 담당자에게 제안

- Q5 조건 COUNT: 5.889 → 1.364ms, 이 측정에서는 4.32배.
- 추천 후보: `CREATE INDEX idx_sv_status_due ON system_vulnerabilities (status, due_date);`
- status IN과 due_date 범위 필터가 함께 쓰이는 실제 데이터에서도 다시 측정한 뒤 DB 담당자가 schema.sql 반영 여부를 결정한다.
- 인덱스가 모든 쿼리를 개선하지는 않는다. 추가 인덱스는 저장 공간과 INSERT/UPDATE 유지 비용도 필요하다.
- 단일 데이터 분포와 한 번의 조건별 20회 측정 결과다. PC·선택도·버퍼 상태·반환량·정렬에 따라 결과가 달라진다.

## 6. EXPLAIN ANALYZE 원문

### before / overdue_count

```text
-> Aggregate: count(0)  (cost=3389 rows=1) (actual time=6.57..6.57 rows=1 loops=1)
    -> Filter: ((sv.`status` in ('open','in_progress')) and (sv.due_date < <cache>(curdate())))  (cost=2723 rows=6665) (actual time=0.0883..6.49 rows=2806 loops=1)
        -> Table scan on sv  (cost=2723 rows=39996) (actual time=0.0832..4.16 rows=40009 loops=1)

```

### before / join_group

```text
-> Sort: s.system_id, s.hostname  (actual time=58.4..59.1 rows=20003 loops=1)
    -> Table scan on <temporary>  (actual time=52.6..54 rows=20003 loops=1)
        -> Aggregate using temporary table  (actual time=52.6..52.6 rows=20003 loops=1)
            -> Nested loop left join  (cost=16040 rows=40038) (actual time=0.0492..42.8 rows=20538 loops=1)
                -> Covering index scan on s using uq_systems_hostname  (cost=2027 rows=20024) (actual time=0.0327..2.59 rows=20003 loops=1)
                -> Filter: (sv.`status` in ('open','in_progress'))  (cost=0.5 rows=2) (actual time=0.0018..0.00189 rows=0.315 loops=20003)
                    -> Index lookup on sv using fk_sv_installed_software (system_id=s.system_id)  (cost=0.5 rows=2) (actual time=0.00143..0.00169 rows=2 loops=20003)

```

### before / correlated

```text
-> Index scan on s using PRIMARY  (cost=2027 rows=20024) (actual time=0.0446..2.52 rows=20003 loops=1)
-> Select #2 (subquery in projection; dependent)
    -> Aggregate: count(0)  (cost=0.7 rows=1) (actual time=0.00237..0.00239 rows=1 loops=20003)
        -> Filter: (sv.`status` in ('open','in_progress'))  (cost=0.6 rows=1) (actual time=0.00214..0.00224 rows=0.315 loops=20003)
            -> Index lookup on sv using fk_sv_installed_software (system_id=s.system_id)  (cost=0.6 rows=2) (actual time=0.00173..0.00201 rows=2 loops=20003)

```

### before / overdue_detail

```text
-> Sort: sv.due_date, s.hostname, sv.cve_id  (actual time=12.9..13 rows=2806 loops=1)
    -> Stream results  (cost=5055 rows=6665) (actual time=0.162..11.6 rows=2806 loops=1)
        -> Nested loop inner join  (cost=5055 rows=6665) (actual time=0.159..11.1 rows=2806 loops=1)
            -> Filter: ((sv.`status` in ('open','in_progress')) and (sv.due_date < <cache>(curdate())))  (cost=2723 rows=6665) (actual time=0.15..9.31 rows=2806 loops=1)
                -> Table scan on sv  (cost=2723 rows=39996) (actual time=0.141..6.77 rows=40009 loops=1)
            -> Single-row index lookup on s using PRIMARY (system_id=sv.system_id)  (cost=0.25 rows=1) (actual time=517e-6..534e-6 rows=1 loops=2806)

```

### due-status / overdue_count

```text
-> Aggregate: count(0)  (cost=4889 rows=1) (actual time=3.19..3.19 rows=1 loops=1)
    -> Filter: ((sv.`status` in ('open','in_progress')) and (sv.due_date < <cache>(curdate())))  (cost=3915 rows=9734) (actual time=0.105..3.1 rows=2806 loops=1)
        -> Covering index range scan on sv using idx_sqlbench_due_status over (NULL < due_date < '2026-11-29')  (cost=3915 rows=19468) (actual time=0.103..2.04 rows=17759 loops=1)

```

### due-status / join_group

```text
-> Sort: s.system_id, s.hostname  (actual time=72.6..73.3 rows=20003 loops=1)
    -> Table scan on <temporary>  (actual time=65.5..67.1 rows=20003 loops=1)
        -> Aggregate using temporary table  (actual time=65.5..65.5 rows=20003 loops=1)
            -> Nested loop left join  (cost=15669 rows=38977) (actual time=0.0535..52.5 rows=20538 loops=1)
                -> Covering index scan on s using uq_systems_hostname  (cost=2027 rows=20024) (actual time=0.0348..3.13 rows=20003 loops=1)
                -> Filter: (sv.`status` in ('open','in_progress'))  (cost=0.487 rows=1.95) (actual time=0.00222..0.00233 rows=0.315 loops=20003)
                    -> Index lookup on sv using fk_sv_installed_software (system_id=s.system_id)  (cost=0.487 rows=1.95) (actual time=0.0018..0.0021 rows=2 loops=20003)

```

### due-status / correlated

```text
-> Index scan on s using PRIMARY  (cost=2027 rows=20024) (actual time=0.0336..2.37 rows=20003 loops=1)
-> Select #2 (subquery in projection; dependent)
    -> Aggregate: count(0)  (cost=0.681 rows=1) (actual time=0.00228..0.0023 rows=1 loops=20003)
        -> Filter: (sv.`status` in ('open','in_progress'))  (cost=0.584 rows=0.973) (actual time=0.00207..0.00216 rows=0.315 loops=20003)
            -> Index lookup on sv using fk_sv_installed_software (system_id=s.system_id)  (cost=0.584 rows=1.95) (actual time=0.00168..0.00195 rows=2 loops=20003)

```

### due-status / overdue_detail

```text
-> Sort: sv.due_date, s.hostname, sv.cve_id  (actual time=14..14.1 rows=2806 loops=1)
    -> Stream results  (cost=7357 rows=9734) (actual time=0.158..12.5 rows=2806 loops=1)
        -> Nested loop inner join  (cost=7357 rows=9734) (actual time=0.154..11.9 rows=2806 loops=1)
            -> Filter: ((sv.`status` in ('open','in_progress')) and (sv.due_date < <cache>(curdate())))  (cost=3950 rows=9734) (actual time=0.147..10.1 rows=2806 loops=1)
                -> Table scan on sv  (cost=3950 rows=38936) (actual time=0.142..7.31 rows=40009 loops=1)
            -> Single-row index lookup on s using PRIMARY (system_id=sv.system_id)  (cost=0.25 rows=1) (actual time=522e-6..539e-6 rows=1 loops=2806)

```

### status-due / overdue_count

```text
-> Aggregate: count(0)  (cost=846 rows=1) (actual time=0.927..0.927 rows=1 loops=1)
    -> Filter: ((sv.`status` in ('open','in_progress')) and (sv.due_date < <cache>(curdate())))  (cost=565 rows=2806) (actual time=0.0258..0.844 rows=2806 loops=1)
        -> Covering index range scan on sv using idx_sqlbench_status_due over (status = 'open' AND NULL < due_date < '2026-11-29') OR (status = 'in_progress' AND NULL < due_date < '2026-11-29')  (cost=565 rows=2806) (actual time=0.0241..0.386 rows=2806 loops=1)

```

### status-due / join_group

```text
-> Sort: s.system_id, s.hostname  (actual time=61.5..62.2 rows=20003 loops=1)
    -> Table scan on <temporary>  (actual time=55.5..56.9 rows=20003 loops=1)
        -> Aggregate using temporary table  (actual time=55.5..55.5 rows=20003 loops=1)
            -> Nested loop left join  (cost=15839 rows=39463) (actual time=0.0417..45.2 rows=20538 loops=1)
                -> Covering index scan on s using uq_systems_hostname  (cost=2027 rows=20024) (actual time=0.0265..2.79 rows=20003 loops=1)
                -> Filter: (sv.`status` in ('open','in_progress'))  (cost=0.493 rows=1.97) (actual time=0.00189..0.002 rows=0.315 loops=20003)
                    -> Index lookup on sv using uq_sv_system_cve (system_id=s.system_id)  (cost=0.493 rows=1.97) (actual time=0.00152..0.0018 rows=2 loops=20003)

```

### status-due / correlated

```text
-> Index scan on s using PRIMARY  (cost=2027 rows=20024) (actual time=0.0449..2.31 rows=20003 loops=1)
-> Select #2 (subquery in projection; dependent)
    -> Aggregate: count(0)  (cost=0.555 rows=1) (actual time=0.0022..0.00222 rows=1 loops=20003)
        -> Filter: (sv.`status` in ('open','in_progress'))  (cost=0.524 rows=0.311) (actual time=0.002..0.00209 rows=0.315 loops=20003)
            -> Index lookup on sv using uq_sv_system_cve (system_id=s.system_id)  (cost=0.524 rows=1.97) (actual time=0.00163..0.00189 rows=2 loops=20003)

```

### status-due / overdue_detail

```text
-> Sort: sv.due_date, s.hostname, sv.cve_id  (actual time=6.43..6.53 rows=2806 loops=1)
    -> Stream results  (cost=2245 rows=2806) (actual time=0.293..5.16 rows=2806 loops=1)
        -> Nested loop inner join  (cost=2245 rows=2806) (actual time=0.29..4.67 rows=2806 loops=1)
            -> Index range scan on sv using idx_sqlbench_status_due over (status = 'open' AND NULL < due_date < '2026-11-29') OR (status = 'in_progress' AND NULL < due_date < '2026-11-29'), with index condition: ((sv.`status` in ('open','in_progress')) and (sv.due_date < <cache>(curdate())))  (cost=1263 rows=2806) (actual time=0.284..2.7 rows=2806 loops=1)
            -> Single-row index lookup on s using PRIMARY (system_id=sv.system_id)  (cost=0.25 rows=1) (actual time=589e-6..605e-6 rows=1 loops=2806)

```
