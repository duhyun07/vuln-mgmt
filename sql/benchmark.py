"""반복 측정 + 동일 SQL의 EXPLAIN/EXPLAIN ANALYZE 및 원시 JSON 저장.

python sql/benchmark.py --label before --repeat 20 --output docs/benchmark/before.json
"""
import argparse
import hashlib
import json
import platform
import statistics
import time
from datetime import datetime

from sql_support import connect, dump_json

QUERIES = {
    'overdue_count': """SELECT COUNT(*) FROM system_vulnerabilities sv
        WHERE sv.status IN ('open', 'in_progress') AND sv.due_date < CURDATE()""",
    'join_group': """SELECT s.system_id, s.hostname, COUNT(sv.sv_id) AS unresolved
        FROM systems s LEFT JOIN system_vulnerabilities sv
          ON sv.system_id = s.system_id AND sv.status IN ('open', 'in_progress')
        GROUP BY s.system_id, s.hostname ORDER BY s.system_id""",
    'correlated': """SELECT s.system_id, s.hostname,
          (SELECT COUNT(*) FROM system_vulnerabilities sv
           WHERE sv.system_id = s.system_id AND sv.status IN ('open', 'in_progress')) AS unresolved
        FROM systems s ORDER BY s.system_id""",
    'overdue_detail': """SELECT s.hostname, sv.cve_id, sv.due_date
        FROM system_vulnerabilities sv JOIN systems s ON s.system_id = sv.system_id
        WHERE sv.status IN ('open', 'in_progress') AND sv.due_date < CURDATE()
        ORDER BY sv.due_date, s.hostname, sv.cve_id""",
}


def fingerprint(rows):
    return hashlib.sha256(json.dumps(rows, default=str, ensure_ascii=False).encode()).hexdigest()


def run(label, repeat=20):
    if repeat < 2:
        raise ValueError('repeat must be >= 2')
    with connect() as conn, conn.cursor() as cur:
        cur.execute('SELECT VERSION(), CURDATE(), @@session.time_zone, @@sql_mode')
        version, day, timezone, mode = cur.fetchone()
        cur.execute('ANALYZE TABLE system_vulnerabilities')
        cur.fetchall()
        cur.execute('SELECT COUNT(*) FROM systems')
        servers = cur.fetchone()[0]
        cur.execute('SELECT status, COUNT(*) FROM system_vulnerabilities GROUP BY status ORDER BY status')
        statuses = dict(cur.fetchall())
        cur.execute('SHOW INDEX FROM system_vulnerabilities')
        indexes = [dict(zip([c[0] for c in cur.description], row)) for row in cur.fetchall()]
        result = dict(label=label, measured_at=datetime.now().astimezone().isoformat(),
                      mysql_version=version, base_date=str(day), session_time_zone=timezone,
                      sql_mode=mode, python=platform.python_version(), platform=platform.platform(),
                      servers=servers, sv_rows=sum(statuses.values()), status_counts=statuses,
                      repeat=repeat, warmup=1, indexes=indexes, queries={})
        for name, sql in QUERIES.items():
            cur.execute(sql)
            rows = cur.fetchall()  # warmup
            expected = fingerprint(rows)
            times = []
            for _ in range(repeat):
                start = time.perf_counter()
                cur.execute(sql)
                rows = cur.fetchall()
                times.append((time.perf_counter() - start) * 1000)
                if fingerprint(rows) != expected:
                    raise RuntimeError(f'{name}: result changed during timing')
            cur.execute('EXPLAIN ' + sql)
            columns = [c[0] for c in cur.description]
            explain = [dict(zip(columns, row)) for row in cur.fetchall()]
            cur.execute('EXPLAIN ANALYZE ' + sql)
            analyze = '\n'.join(row[0] for row in cur.fetchall())
            result['queries'][name] = dict(sql=' '.join(sql.split()), rows=len(rows),
                result_hash=expected, scalar=rows[0][0] if name == 'overdue_count' else None,
                mean_ms=statistics.mean(times), min_ms=min(times), max_ms=max(times),
                median_ms=statistics.median(times), stdev_ms=statistics.stdev(times),
                samples_ms=times, explain=explain, explain_analyze=analyze)
        if result['queries']['join_group']['result_hash'] != result['queries']['correlated']['result_hash']:
            raise AssertionError('JOIN and correlated query results differ')
        return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--label', required=True)
    parser.add_argument('--repeat', type=int, default=20)
    parser.add_argument('--output')
    args = parser.parse_args()
    data = run(args.label, args.repeat)
    if args.output:
        dump_json(args.output, data)
    print(f"MySQL {data['mysql_version']}, sv {data['sv_rows']}행, 서버 {data['servers']}대, {args.repeat}회")
    print('| query | label | rows | mean(ms) | min(ms) | max(ms) |')
    print('|---|---|---:|---:|---:|---:|')
    for name, q in data['queries'].items():
        print(f"| {name} | {args.label} | {q['rows']} | {q['mean_ms']:.3f} | {q['min_ms']:.3f} | {q['max_ms']:.3f} |")


if __name__ == '__main__':
    main()
