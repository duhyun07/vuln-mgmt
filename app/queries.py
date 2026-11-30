"""②가 만든 sql/query_catalog.json을 읽어서 id로 쿼리를 실행한다."""
import json
from pathlib import Path

from db import fetch_df

CATALOG_PATH = Path(__file__).resolve().parent.parent / "sql" / "query_catalog.json"

# [임시] catalog가 아직 없을 때만 쓰는 쿼리. ②의 query_catalog.json이 오면 이 부분은 지운다.
TEMP_QUERIES = [
    {
        "id": "temp_open_by_server",
        "title": "[임시] 서버별 미해결 건수",
        "description": "catalog가 오기 전까지 화면을 만들어 보기 위한 임시 쿼리",
        "sql": "SELECT hostname, COUNT(*) AS open_count FROM v_open_risks GROUP BY hostname ORDER BY open_count DESC",
        "params": [],
    },
    {
        "id": "temp_high_cvss",
        "title": "[임시] CVSS 기준 이상 미해결 건",
        "description": "catalog가 오기 전까지 쓰는 임시 쿼리",
        "sql": "SELECT hostname, cve_id, cvss_score, assignee_name FROM v_open_risks "
               "WHERE cvss_score >= %(min_cvss)s ORDER BY cvss_score DESC",
        "params": [{"name": "min_cvss", "label": "최소 CVSS", "type": "float", "default": 7.0}],
    },
]


def load_catalog():
    """catalog 파일이 있으면 그것을, 없으면 임시 쿼리를 돌려준다."""
    if CATALOG_PATH.exists():
        with open(CATALOG_PATH, encoding="utf-8") as f:
            return json.load(f)["queries"]
    return TEMP_QUERIES


def get_query(query_id):
    for q in load_catalog():
        if q["id"] == query_id:
            return q
    raise KeyError(f"catalog에 없는 쿼리 id: {query_id}")


def run_query(query_id, values=None):
    """id로 쿼리를 찾아 실행한다. values에 없는 파라미터는 catalog의 default를 쓴다."""
    q = get_query(query_id)
    values = values or {}
    params = {}
    for p in q["params"]:
        raw = values.get(p["name"], p["default"])
        # catalog에 적힌 type대로 변환해서 넘긴다 (화면 위젯 값이 문자열로 와도 안전하게)
        params[p["name"]] = {"int": int, "float": float, "str": str, "date": str}[p["type"]](raw)
    return fetch_df(q["sql"], params or None)