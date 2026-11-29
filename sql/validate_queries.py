"""공식 채점기와 별개의 자체 검증. INSERT 실험은 항상 ROLLBACK.

python sql/validate_queries.py --output docs/validation_results.json
python sql/validate_queries.py --static
"""
import argparse
import re
from datetime import date, timedelta
from decimal import Decimal

from sql_support import ROOT, catalog, connect, dump_json


def normalized(sql):
    return ' '.join(sql.rstrip().rstrip(';').split())


def static_checks(queries):
    ids = [q['id'] for q in queries]
    assert len(ids) == len(set(ids))
    for q in queries:
        assert q['sql'].startswith('SELECT ') and ';' not in q['sql']
        assert set(re.findall(r'%\((\w+)\)s', q['sql'])) == {p['name'] for p in q['params']}
        assert '\n' not in q['sql']
    files = {'q05.sql':'q5_overdue_submission','q06_rate.sql':'q6_system_patch_rate',
             'q06_units.sql':'q6_unresolved_units','q07.sql':'q3_above_average_open'}
    by_id = {q['id']: q for q in queries}
    for file, id in files.items():
        expected = by_id[id]['sql'].replace('%(base_date)s', '%s')
        assert normalized((ROOT/'sql'/file).read_text(encoding='utf-8')) == expected
    return 'catalog 10개 및 제출 파일 4개 SQL 일치 통과'


def validate():
    queries = catalog()
    result = {'static':static_checks(queries), 'official_judge':'미실행: 현재 저장소에 judge/ 없음',
              'seed':{}, 'checks':[]}
    by_id = {q['id']:q for q in queries}
    with connect() as conn, conn.cursor() as cur:
        cur.execute('SELECT VERSION(), CURDATE()')
        result['mysql_version'], today = cur.fetchone()
        result['base_date'] = str(today)
        cur.execute('SELECT COUNT(*) FROM system_vulnerabilities')
        assert cur.fetchone()[0] == 9, 'seed 9행 DB에서 실행하세요. 대량 데이터 적재 전 검증 필요.'

        def query(id, overrides=None):
            q = by_id[id]
            params = {p['name']:p['default'] for p in q['params']}
            params.update(overrides or {})
            cur.execute(q['sql'], params or None)
            return cur.fetchall()

        for q in queries:
            overrides = {}
            if q['id'] == 'q7_daily_patched':
                overrides = {'from_date': today-timedelta(days=30), 'to_date':today+timedelta(days=1)}
            if q['id'] == 'q5_overdue_submission':
                overrides = {'base_date':today}
            rows = query(q['id'], overrides)
            result['seed'][q['id']] = {'columns':[c[0] for c in cur.description], 'rows':rows}
        seed = {k:v['rows'] for k,v in result['seed'].items()}
        assert len(seed['q1_system_vulnerabilities']) == 4
        assert seed['q1_system_vulnerabilities'][-1][3] is None
        assert len(seed['q2_high_risk_open']) == 2
        assert seed['q3_servers_with_open'] == ((2,),)
        assert seed['q3_above_average_open'] == (('web-prod-01',4),)
        assert seed['q4_software_distribution'] == (
            ('Apache HTTP Server',3,Decimal('6.47'),1,0,2,0,0),
            ('OpenSSH',2,Decimal('7.50'),0,1,0,0,1))
        assert [r[5] for r in seed['q5_overdue_open']] == [10,3]
        assert seed['q6_system_patch_rate'] == (
            ('dev-01',2,2,Decimal('100.0')),('web-prod-01',4,0,Decimal('0.0')),
            ('web-prod-02',3,1,Decimal('33.3')))
        assert seed['q7_daily_patched'] == tuple((today-timedelta(days=n),1) for n in (6,2,1))
        assert seed['q6_unresolved_units'] == ((5,5,2),)
        assert seed['q5_overdue_submission'] == (
            ('web-prod-01','CVE-0000-0001',today-timedelta(days=10)),
            ('web-prod-01','CVE-0000-0002',today-timedelta(days=3)))
        cur.execute('SELECT hostname,total_count,patched_count,patch_rate_pct FROM v_system_patch_rate ORDER BY hostname')
        assert cur.fetchall() == seed['q6_system_patch_rate']
        cur.execute('SELECT COUNT(*) FROM v_open_risks WHERE is_overdue=1')
        assert cur.fetchone()[0] == len(seed['q5_overdue_open'])
        result['checks'].append('seed 10개 쿼리 예상값 및 DB 뷰 2개 교차 검증 PASS')
        for row in query('q4_software_distribution', {'ubuntu_release':'99.99'}):
            assert row[1] == 0 and row[2] is None and all(x == 0 for x in row[3:])
        result['checks'].append('Q4 릴리스 연결 0건: CVE/위험도/미산정 모두 0, 평균 NULL PASS')
        conn.rollback()
        try:
            cur.execute('SELECT COUNT(*) FROM patch_history')
            history_before = cur.fetchone()[0]
            ids = []
            for i in range(4):
                cur.execute("INSERT INTO systems(hostname,ubuntu_release,environment) VALUES (%s,'24.04','dev')",(f'__sql_validation_{i}',))
                ids.append(cur.lastrowid)
                cur.execute("INSERT INTO installed_software(system_id,software_id,installed_version) VALUES (%s,2,'FAKE-test')",(ids[-1],))
            records = [
                (ids[0],'CVE-0000-0002','open',today,None),
                (ids[1],'CVE-0000-0002','in_progress',today-timedelta(days=1),None),
                (ids[1],'CVE-0000-0004','open',None,None),
                (ids[2],'CVE-0000-0002','patched',today-timedelta(days=5),'2000-01-01 00:00:00'),
                (ids[2],'CVE-0000-0004','risk_accepted',today-timedelta(days=10),None),
                (ids[0],'CVE-0000-0004','patched',None,'2000-01-02 00:00:00'),
            ]
            for sid,cve,status,due,patched in records:
                cur.execute('''INSERT INTO system_vulnerabilities
                  (system_id,cve_id,software_id,status,assignee_id,due_date,patched_at,updated_by)
                  VALUES (%s,%s,2,%s,NULL,%s,%s,NULL)''',(sid,cve,status,due,patched))
            rate = {r[0]:r[1:] for r in query('q6_system_patch_rate')}
            assert rate['__sql_validation_3'] == (0,0,None)
            assert rate['__sql_validation_2'] == (2,1,Decimal('50.0'))
            result['checks'].append('0건 서버 0/0/NULL 및 risk_accepted 분모 포함 PASS')
            cur.execute('SELECT system_id,hostname FROM systems')
            counts = {sid:[name,0] for sid,name in cur.fetchall()}
            cur.execute("SELECT system_id FROM system_vulnerabilities WHERE status IN ('open','in_progress')")
            for (sid,) in cur.fetchall():
                counts[sid][1] += 1
            total = sum(n for _,n in counts.values())
            expected = tuple(sorted(((name,n) for name,n in counts.values() if n*len(counts)>total),key=lambda x:(-x[1],x[0])))
            assert query('q3_above_average_open') == expected
            assert ('__sql_validation_1',2) in expected
            result['checks'].append('Q3/#7 0건 서버 포함 평균과 Python 정수 비교 기준 일치 PASS')
            overdue = query('q5_overdue_submission',{'base_date':today})
            assert [r[0] for r in overdue if r[0].startswith('__sql_validation_')] == ['__sql_validation_1']
            result['checks'].append('Q5 오늘 기한/NULL 기한/완료/위험수용 제외, 과거 미해결만 포함 PASS')
            assert query('q7_daily_patched',{'from_date':'2000-01-01','to_date':'2000-01-02'}) == ((date(2000,1,1),1),)
            result['checks'].append('Q7 시작일 자정 포함 / 종료일 자정 제외 PASS')
            cur.execute("INSERT INTO staff(name,team,email) VALUES ('검증용','테스트','sql-validation@example.com')")
            counts_null = []
            for sql in [
                'SELECT COUNT(*) FROM staff WHERE staff_id NOT IN (SELECT assignee_id FROM system_vulnerabilities)',
                'SELECT COUNT(*) FROM staff st WHERE NOT EXISTS (SELECT 1 FROM system_vulnerabilities sv WHERE sv.assignee_id=st.staff_id)',
                'SELECT COUNT(*) FROM staff WHERE staff_id NOT IN (SELECT assignee_id FROM system_vulnerabilities WHERE assignee_id IS NOT NULL)',
            ]:
                cur.execute(sql)
                counts_null.append(cur.fetchone()[0])
            assert counts_null == [0,1,1]
            result['not_in_comparison'] = dict(zip(['NOT IN','NOT EXISTS','NOT IN (NULL 제외)'],counts_null))
            result['checks'].append('NOT IN / NOT EXISTS / NULL 제외 NOT IN: 0 / 1 / 1 PASS')
        finally:
            conn.rollback()
        cur.execute('SELECT COUNT(*) FROM system_vulnerabilities')
        assert cur.fetchone()[0] == 9
        cur.execute('SELECT COUNT(*) FROM patch_history')
        assert cur.fetchone()[0] == history_before
        cur.execute("SELECT COUNT(*) FROM systems WHERE hostname LIKE '__sql_validation_%'")
        assert cur.fetchone()[0] == 0
        result['checks'].append('실험 후 ROLLBACK: seed 9건/이력 건수 유지, 실험 서버 없음 PASS')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--static', action='store_true')
    parser.add_argument('--output', default='docs/validation_results.json')
    args = parser.parse_args()
    if args.static:
        print(static_checks(catalog()))
    else:
        result = validate()
        dump_json(args.output,result)
        for check in result['checks']:
            print(check)
        print(result['official_judge'])


if __name__ == '__main__':
    main()
