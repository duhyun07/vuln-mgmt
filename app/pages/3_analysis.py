"""분석 화면: ②의 query_catalog.json 쿼리를 골라 실행하고 표·차트로 보여준다."""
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

# 숫자 컬럼이 있으면 첫 번째 컬럼 기준 막대 차트
numeric = result.select_dtypes("number").columns.tolist()
if len(result) and numeric:
    st.bar_chart(result.set_index(result.columns[0])[numeric[0]])

with st.expander("실행한 SQL 보기"):
    st.code(chosen["sql"], language="sql")
    st.write("파라미터:", values)