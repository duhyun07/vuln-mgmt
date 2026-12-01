"""분석 화면: ②의 query_catalog.json 쿼리를 골라 실행하고 표·차트로 보여준다."""
import pandas as pd
import streamlit as st

from queries import load_catalog, run_query

st.title("분석")

catalog = load_catalog()
titles = {q["title"]: q for q in catalog}
chosen = titles[st.selectbox("분석 질문", list(titles))]
st.caption(chosen["description"])

# catalog의 params 정의대로 입력 위젯을 자동으로 만든다
values = {}
for p in chosen["params"]:
    if p["type"] == "int":
        values[p["name"]] = st.number_input(p["label"], value=int(p["default"]), step=1)
    elif p["type"] == "float":
        values[p["name"]] = st.number_input(p["label"], value=float(p["default"]), step=0.1)
    else:
        values[p["name"]] = st.text_input(p["label"], value=str(p["default"]))

result = run_query(chosen["id"], values)
st.dataframe(result, hide_index=True, width="stretch")

# 막대 차트: 첫 번째 컬럼을 x축(라벨)으로, 그 외 첫 숫자 컬럼을 값으로
# (첫 컬럼 자체가 숫자인 집계 결과 — 예: sv_count, cve_count 한 줄 — 는 컬럼별 막대로)
if len(result):
    label_col = result.columns[0]
    if pd.api.types.is_numeric_dtype(result[label_col]):
        if len(result) == 1:
            st.bar_chart(result.select_dtypes("number").iloc[0])
    else:
        numeric = [c for c in result.select_dtypes("number").columns if c != label_col]
        if numeric:
            st.bar_chart(result.set_index(label_col)[numeric[0]])

with st.expander("실행한 SQL 보기"):
    st.code(chosen["sql"], language="sql")
    st.write("파라미터:", values)