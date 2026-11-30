"""(선택) Ubuntu 서버의 dpkg-query 출력을 installed_software에 적재한다.

서버에서 먼저 실행:
  dpkg-query -W -f='${db:Status-Abbrev}\t${Package}\t${source:Package}\t${Version}\n' \
    openssh-server openssh-client apache2 > dpkg_dev-02.tsv
그다음:
  python data/load_dpkg.py --hostname dev-02 --file data/dpkg_dev-02.tsv
"""
import argparse

from load_db import connect


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--hostname", required=True)
    parser.add_argument("--file", required=True)
    args = parser.parse_args()

    found = {}   # source_package → 설치 버전
    with open(args.file, encoding="utf-8") as f:
        for line in f:
            parts = line.rstrip("\n").split("\t")
            if len(parts) != 4:
                continue
            status, package, source, version = parts
            if status.strip() != "ii":      # ii = 정상 설치됨. un(설치 안 됨) 등은 건너뜀
                continue
            # 바이너리 패키지(openssh-server, openssh-client)는 같은 소스 패키지(openssh)에서 나온다.
            # 같은 소스에서 나온 바이너리는 버전이 같으므로 하나만 남긴다.
            found[source] = version

    conn = connect()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT system_id FROM systems WHERE hostname = %s", (args.hostname,))
            row = cur.fetchone()
            if row is None:
                raise SystemExit(f"systems에 {args.hostname}가 없어요.")
            system_id = row[0]
            cur.execute("SELECT source_package, software_id FROM software")
            software_ids = dict(cur.fetchall())
            for source, version in found.items():
                if source not in software_ids:
                    continue
                # 이미 있으면 버전만 UPDATE (DELETE 후 INSERT 하면 조치 건의 복합 FK 때문에 실패)
                cur.execute(
                    "INSERT INTO installed_software (system_id, software_id, installed_version, collected_at) "
                    "VALUES (%s, %s, %s, NOW()) AS new "
                    "ON DUPLICATE KEY UPDATE installed_version = new.installed_version, collected_at = NOW()",
                    (system_id, software_ids[source], version),
                )
                print(f"{args.hostname}: {source} = {version}")
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


if __name__ == "__main__":
    main()
