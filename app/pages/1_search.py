"""검색 화면: 필터 위젯 → 파라미터 → 쿼리 → 표"""
import streamlit as st

from db import fetch_df

st.title("취약점 검색")

col1, col2, col3, col4 = st.columns(4)
cve_text = col1.text_input("CVE 번호 (일부만 입력해도 됨)")
software = col2.selectbox("소프트웨어", ["전체", "Apache HTTP Server", "OpenSSH"])
cvss_range = col3.slider("CVSS 범위", 0.0, 10.0, (0.0, 10.0), step=0.1)
statuses = col4.multiselect("조치 상태", ["open", "in_progress", "patched", "risk_accepted"],
                            default=["open", "in_progress"])
include_no_score = st.checkbox("CVSS 점수가 없는 취약점도 포함", value=True)

# 조건 문장은 코드에 고정된 문자열만 붙이고, 사용자가 입력한 값은 전부 params로 넘긴다.
conditions = []
params = []
if cve_text:
    conditions.append("v.cve_id LIKE %s")
    params.append(f"%{cve_text}%")
if software != "전체":
    conditions.append("sw.name = %s")
    params.append(software)
if include_no_score:
    conditions.append("(v.cvss_score BETWEEN %s AND %s OR v.cvss_score IS NULL)")
else:
    conditions.append("v.cvss_score BETWEEN %s AND %s")
params.extend(cvss_range)
if statuses:
    conditions.append("sv.status IN (" + ", ".join(["%s"] * len(statuses)) + ")")
    params.extend(statuses)

sql = """
SELECT sv.sv_id, s.hostname, sw.name AS software, v.cve_id, v.cvss_score,
       sv.status, st.name AS assignee, sv.due_date
FROM system_vulnerabilities sv
JOIN systems s          ON s.system_id = sv.system_id
JOIN software sw        ON sw.software_id = sv.software_id
JOIN vulnerabilities v  ON v.cve_id = sv.cve_id
LEFT JOIN staff st      ON st.staff_id = sv.assignee_id
WHERE """ + " AND ".join(conditions) + """
ORDER BY v.cvss_score DESC, s.hostname"""

result = fetch_df(sql, params)
st.write(f"검색 결과 {len(result)}건")
st.dataframe(result, hide_index=True, width="stretch")
with st.expander("실행한 SQL 보기"):
    st.code(sql, language="sql")
    st.write("파라미터:", params)