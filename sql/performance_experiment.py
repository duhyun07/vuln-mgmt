"""전용 실험 DB에서 인덱스 2종을 차례로 생성/측정/제거한다.

python sql/performance_experiment.py --repeat 20
기존 인덱스가 있으면 중단. schema.sql은 수정하지 않는다.
"""
import argparse
from pathlib import Path

from benchmark import run
from sql_support import ROOT, connect, dump_json

TRIALS = [('before',None),('due-status',('idx_sqlbench_due_status','due_date, status')),
          ('status-due',('idx_sqlbench_status_due','status, due_date'))]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--repeat',type=int,default=20)
    args = p.parse_args()
    results = []
    out = ROOT/'docs/benchmark'
    with connect() as conn, conn.cursor() as cur:
        cur.execute('SHOW INDEX FROM system_vulnerabilities')
        names = {row[2] for row in cur.fetchall()}
        if names & {'idx_sqlbench_due_status','idx_sqlbench_status_due','idx_sv_status_due'}:
            raise RuntimeError('experiment/recommended index already exists; use a clean experiment DB')
        for label,index in TRIALS:
            created = False
            try:
                if index:
                    cur.execute(f'CREATE INDEX {index[0]} ON system_vulnerabilities ({index[1]})')
                    created = True
                data = run(label,args.repeat)
                if results:
                    assert all(data['queries'][key]['result_hash'] == results[0]['queries'][key]['result_hash'] for key in data['queries'])
                dump_json(out/f'{label}.json',data)
                results.append(data)
                print(label, {name:round(q['mean_ms'],3) for name,q in data['queries'].items()},flush=True)
            finally:
                if created:
                    cur.execute(f'DROP INDEX {index[0]} ON system_vulnerabilities')

    before, reverse, after = results
    lines = ['# 쿼리 성능 분석','', '## 측정 조건','',
        f"- 실행일: {before['base_date']}. MySQL {before['mysql_version']} (Docker), {before['platform']} / Python {before['python']}.",
        f"- 서버 {before['servers']:,}대, system_vulnerabilities {before['sv_rows']:,}행. 개발 seed 9건 + 전용 가짜 대량 데이터 40,000건.",
        '- 생성: `python sql/prepare_benchmark.py --servers 20000 --seed 20261129`. 실제 CVE 수집 데이터가 아님.',
        f"- 상태 분포: {before['status_counts']}.",
        f"- 각 SQL 최초 1회 워밍업 제외 후 {args.repeat}회 실행. execute + fetchall의 클라이언트 경과 시간(ms).",
        '- COUNT 결과 1행과 서버 목록 반환은 반환량이 다르므로 서로 직접 비교하지 않는다.',
        '- 같은 PC/데이터/기준일, before → (due_date,status) → (status,due_date). 캐시는 유지하며 쿼리 캐시를 강제 초기화하지 않았다.',
        '- 각 반복 결과와 조건 전후 결과를 SHA-256으로 대조. JOIN과 상관 서브쿼리는 전체 반환값이 일치했다.',
        '- 기본 PK/UNIQUE/FK 인덱스는 유지. 실험 인덱스는 각 측정 뒤 제거. schema.sql 수정 없음.',
        '- 원시 결과·20회 표본·EXPLAIN/EXPLAIN ANALYZE: [before](benchmark/before.json), [역순](benchmark/due-status.json), [정순](benchmark/status-due.json).',
        '', '## 1. 인덱스 전후와 컬럼 순서','',
        '| SQL | 추가 인덱스 | 평균(ms) | 최소(ms) | 최대(ms) | 표준편차(ms) | before/현재 |',
        '|---|---|---:|---:|---:|---:|---:|']
    for data in results:
        for name,q in data['queries'].items():
            ratio=before['queries'][name]['mean_ms']/q['mean_ms']
            lines.append(f"| {name} | {data['label']} | {q['mean_ms']:.3f} | {q['min_ms']:.3f} | {q['max_ms']:.3f} | {q['stdev_ms']:.3f} | {ratio:.2f}배 |")
    lines += ['', '## 2. 측정한 SQL과 같은 실행 계획','',
        '`rows`는 옵티마이저 추정치이며 실제 읽은 행 수와 다르다. actual time/rows/loops는 아래 ANALYZE 원문에서 확인한다.',
        'COUNT와 상세 목록은 다른 쿼리이므로 별도로 기록한다. 정렬이 남으면 filesort가 없어졌다고 해석하지 않는다.','',
        '| SQL | 조건 | table | type | key | rows(추정) | Extra |', '|---|---|---|---|---|---:|---|']
    for data in results:
        for name,q in data['queries'].items():
            for e in q['explain']:
                lines.append(f"| {name} | {data['label']} | {e.get('table')} | {e.get('type')} | {e.get('key')} | {e.get('rows')} | {e.get('Extra')} |")
    lines += ['', '## 3. JOIN + GROUP BY와 상관 서브쿼리','',
        '| 조건 | JOIN(ms) | 상관 서브쿼리(ms) | 전체 결과 일치 |', '|---|---:|---:|---|']
    for data in results:
        lines.append(f"| {data['label']} | {data['queries']['join_group']['mean_ms']:.3f} | {data['queries']['correlated']['mean_ms']:.3f} | 예 ({data['servers']:,}행 전체) |")
    lines += ['', '반환 순서를 system_id로 통일해 결과를 비교했다. 모든 서버를 반환하므로 결과 전송·Python 객체 변환 시간도 포함된다.',
        '이 비교에서는 ORDER BY 비용도 포함되어 있다. 실행 계획과 반환량을 함께 보고 이 환경에서의 결과로 한정한다.',
        '', '## 4. NOT IN과 NULL','',
        'seed 검증에서 미배정 assignee_id(NULL)가 있고, 담당 건 없는 담당자를 트랜잭션 안에서 추가했다.','',
        '| 방식 | 반환 담당자 수 |', '|---|---:|', '| NOT IN | 0 |', '| NOT EXISTS | 1 |', '| NOT IN + 서브쿼리 IS NOT NULL | 1 |',
        '', '실험 후 ROLLBACK. [검증 원시 결과](validation_results.json)에 기록했다. NULL 비교는 UNKNOWN이므로 NOT IN 원본은 의도와 다른 결과를 낸다.',
        '', '## 5. 결론 및 DB 담당자에게 제안','']
    q0=before['queries']['overdue_count']; q1=after['queries']['overdue_count']
    lines += [f"- Q5 조건 COUNT: {q0['mean_ms']:.3f} → {q1['mean_ms']:.3f}ms, 이 측정에서는 {q0['mean_ms']/q1['mean_ms']:.2f}배.",
        '- 추천 후보: `CREATE INDEX idx_sv_status_due ON system_vulnerabilities (status, due_date);`',
        '- status IN과 due_date 범위 필터가 함께 쓰이는 실제 데이터에서도 다시 측정한 뒤 DB 담당자가 schema.sql 반영 여부를 결정한다.',
        '- 인덱스가 모든 쿼리를 개선하지는 않는다. 추가 인덱스는 저장 공간과 INSERT/UPDATE 유지 비용도 필요하다.',
        '- 단일 데이터 분포와 한 번의 조건별 20회 측정 결과다. PC·선택도·버퍼 상태·반환량·정렬에 따라 결과가 달라진다.',
        '', '## 6. EXPLAIN ANALYZE 원문','']
    for data in results:
        for name,q in data['queries'].items():
            lines += [f"### {data['label']} / {name}",'','```text',q['explain_analyze'],'```','']
    (ROOT/'docs/performance.md').write_text('\n'.join(lines)+'\n',encoding='utf-8')


if __name__ == '__main__':
    main()
