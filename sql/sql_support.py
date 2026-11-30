"""SQL 도구 공통 설정. 접속 정보는 레포 .env 또는 환경 변수에서 읽는다."""
import json
import os
from pathlib import Path

import pymysql
from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parents[1]


def connect():
    load_dotenv(ROOT / '.env')
    return pymysql.connect(
        host=os.getenv('MYSQL_HOST', '127.0.0.1'),
        port=int(os.getenv('MYSQL_PORT', '3306')),
        user=os.environ['MYSQL_USER'], password=os.environ['MYSQL_PASSWORD'],
        database=os.getenv('MYSQL_DATABASE', 'vuln_mgmt'),
        charset='utf8mb4', autocommit=False,
        connect_timeout=10, read_timeout=120, write_timeout=120,
    )


def catalog():
    return json.loads((ROOT / 'sql/query_catalog.json').read_text(encoding='utf-8'))['queries']


def dump_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2, default=str) + '\n', encoding='utf-8')
