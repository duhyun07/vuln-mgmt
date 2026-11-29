"""패치 관리 화면: 목록 선택 → 상태·담당자 변경 → 한 트랜잭션으로 저장 → 이력 확인"""
import pandas as pd
import pymysql
import streamlit as st

from db import fetch_df, get_connection

st.title("패치 관리")

STATUSES = ["open", "in_progress", "patched", "risk_accepted"]


@st.cache_data(ttl=60)
def load_items():
    return fetch_df("""
        SELECT sv.sv_id, s.hostname, sv.cve_id, sv.status, sv.assignee_id, sv.due_date
        FROM system_vulnerabilities sv
        JOIN systems s ON s.system_id = sv.system_id
        ORDER BY sv.sv_id""")


@st.cache_data(ttl=300)
def load_staff():
    return fetch_df("SELECT staff_id, name FROM staff ORDER BY staff_id")


def change_status(sv_id, new_status, assignee_id, staff_id, note):
    """상태 변경과 비고 기록을 하나의 트랜잭션으로 처리한다. 둘 중 하나라도 실패하면 둘 다 취소."""
    conn = get_connection()
    try:
        with conn.cursor() as cur:
            # 0) 현재 상태를 읽으면서 행을 잠근다 (FOR UPDATE: 커밋 전까지 다른 사람이 이 행을 못 바꿈)
            cur.execute("SELECT status FROM system_vulnerabilities WHERE sv_id = %s FOR UPDATE", (sv_id,))
            old_status = cur.fetchone()["status"]

            # 1) 상태 변경. updated_by를 반드시 같이 SET → 트리거가 patch_history.changed_by에 이 값을 기록
            cur.execute(
                """UPDATE system_vulnerabilities
                      SET status      = %s,
                          patched_at  = IF(%s = 'patched', COALESCE(patched_at, NOW()), patched_at),
                          assignee_id = %s,
                          updated_by  = %s
                    WHERE sv_id = %s""",
                (new_status, new_status, assignee_id, staff_id, sv_id),
            )
            # 2) 트리거가 방금 만든 이력 행에 비고를 남긴다 (상태가 실제로 바뀌었을 때만 이력 행이 생김)
            if note and old_status != new_status:
                cur.execute("SELECT MAX(history_id) AS hid FROM patch_history WHERE sv_id = %s", (sv_id,))
                hid = cur.fetchone()["hid"]
                cur.execute("UPDATE patch_history SET note = %s WHERE history_id = %s", (note, hid))
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


items = load_items()
staff = load_staff()
staff_names = dict(zip(staff["staff_id"], staff["name"]))

# 저장 직후 st.rerun()으로 다시 그려지므로, 성공 메시지는 session_state에 넣어 두었다가 보여준다
if "message" in st.session_state:
    st.success(st.session_state.pop("message"))

st.dataframe(items, hide_index=True, width="stretch")

# 조치 건 선택은 폼 밖에 둔다. 폼 안의 위젯은 "저장"을 누르기 전까지 값이 반영되지 않아서
# 아래의 "현재 상태" 표시와 기본값이 바뀌지 않기 때문이다.
sv_id = st.selectbox("조치 건 (sv_id)", items["sv_id"].tolist())
current = items[items["sv_id"] == sv_id].iloc[0]
st.caption(f"현재: {current['hostname']} / {current['cve_id']} / {current['status']}")

with st.form("change_form"):
    new_status = st.selectbox("새 상태", STATUSES, index=STATUSES.index(current["status"]))
    assignee_options = [None] + staff["staff_id"].tolist()
    current_assignee = None if pd.isna(current["assignee_id"]) else int(current["assignee_id"])
    assignee_id = st.selectbox("담당자", assignee_options, index=assignee_options.index(current_assignee),
                               format_func=lambda x: "(미배정)" if x is None else staff_names[x])
    staff_id = st.selectbox("변경하는 사람 (updated_by)", staff["staff_id"].tolist(),
                            format_func=lambda x: staff_names[x])
    note = st.text_input("비고 (위험 수용 사유 등)")
    submitted = st.form_submit_button("저장")

if submitted:
    try:
        change_status(int(sv_id), new_status, assignee_id, int(staff_id), note)
        st.cache_data.clear()   # 캐시를 지워야 표에 바뀐 값이 바로 보인다
        st.session_state["message"] = "저장했어요."
        st.rerun()              # 바뀐 값으로 화면 전체를 다시 그린다
    except pymysql.err.OperationalError as e:
        if e.args[0] == 3819:
            st.error("CHECK 제약 위반: patched로 바꿀 때는 완료 시각이 필요해요.")
        else:
            st.error(f"DB 오류: {e}")
    except pymysql.err.IntegrityError as e:
        st.error(f"무결성 오류: {e}")

st.subheader("변경 이력")
history = fetch_df("""
    SELECT h.history_id, h.old_status, h.new_status, st.name AS changed_by, h.changed_at, h.note
    FROM patch_history h
    LEFT JOIN staff st ON st.staff_id = h.changed_by
    WHERE h.sv_id = %s
    ORDER BY h.history_id""", (int(sv_id),))
st.dataframe(history, hide_index=True, width="stretch")