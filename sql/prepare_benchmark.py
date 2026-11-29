"""④의 생성기가 없는 현재 저장소용 대체 실험 데이터. 전용 로컬 DB에서만 실행.

python sql/prepare_benchmark.py --servers 20000 --seed 20261129
기존 seed는 유지하며 __sql_bench_ 서버를 추가한다. 삭제/초기화하지 않는다.
실제 CVE를 생성하지 않으며 seed의 CVE-0000-0001/0002만 재사용한다.
"""
import argparse
import random
from datetime import datetime, time, timedelta

from sql_support import connect, dump_json


def prepare(servers, seed):
    if servers < 1:
        raise ValueError('servers must be >= 1')
    rng = random.Random(seed)
    with connect() as conn, conn.cursor() as cur:
        # 정확한 접두사 비교 (LIKE의 _ 와일드카드 방지)
        cur.execute("SELECT hostname FROM systems WHERE LEFT(hostname,12)=%s", ('__sql_bench_',))
        if cur.fetchone():
            raise RuntimeError('benchmark servers already exist; do not run twice')
        cur.execute('SELECT CURDATE()')
        today = cur.fetchone()[0]
        cur.execute("SELECT cve_id FROM vulnerabilities WHERE cve_id IN ('CVE-0000-0001','CVE-0000-0002')")
        if len(cur.fetchall()) != 2:
            raise RuntimeError('requires development fake seed CVEs')
        cur.execute("SELECT software_id FROM software WHERE source_package='apache2'")
        apache = cur.fetchone()[0]
        cur.execute("SELECT software_id FROM software WHERE source_package='openssh'")
        ssh = cur.fetchone()[0]
        cur.execute('SELECT COALESCE(MAX(system_id),0)+1 FROM systems')
        start_id = cur.fetchone()[0]
        try:
            for offset in range(0,servers,1000):
                batch = range(offset,min(offset+1000,servers))
                cur.executemany('INSERT INTO systems(system_id,hostname,ubuntu_release,environment) VALUES (%s,%s,%s,%s)',
                    [(start_id+i,f'__sql_bench_{i+1:06d}','24.04','prod') for i in batch])
                cur.executemany('INSERT INTO installed_software(system_id,software_id,installed_version) VALUES (%s,%s,%s)',
                    [(start_id+i,sw,'FAKE-benchmark') for i in batch for sw in (apache,ssh)])
                records = []
                for i in batch:
                    for sw,cve in [(apache,'CVE-0000-0001'),(ssh,'CVE-0000-0002')]:
                        status = rng.choices(['patched','open','in_progress','risk_accepted'],weights=[80,11,5,4])[0]
                        due = None if rng.random()<0.10 else today+timedelta(days=rng.randint(-60,60))
                        patched = datetime.combine(today-timedelta(days=rng.randint(0,30)),time(12)) if status=='patched' else None
                        records.append((start_id+i,cve,sw,status,due,patched))
                cur.executemany('''INSERT INTO system_vulnerabilities
                    (system_id,cve_id,software_id,status,due_date,patched_at,updated_by)
                    VALUES (%s,%s,%s,%s,%s,%s,NULL)''',records)
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        return dict(generator='sql/prepare_benchmark.py', synthetic=True, fake_cves_only=True,
                    servers_added=servers, sv_added=servers*2, seed=seed, base_date=str(today),
                    distribution_weights=dict(patched=80,open=11,in_progress=5,risk_accepted=4),
                    due_date='10% NULL; otherwise uniform integer days [-60,60]',
                    note='④ data/generate_synthetic.py가 없어 만든 SQL 담당 전용 실험 데이터. 실제 수집 데이터 아님.')


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--servers',type=int,default=20000)
    p.add_argument('--seed',type=int,default=20261129)
    p.add_argument('--output',default='docs/benchmark/dataset.json')
    args = p.parse_args()
    data = prepare(args.servers,args.seed)
    dump_json(args.output,data)
    print(f"added {data['servers_added']} servers / {data['sv_added']} synthetic actions")
