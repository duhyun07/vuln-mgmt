# 실행 가이드

## 처음 한 번
1. `.env.example`을 복사해 `.env` 만들기
2. Docker Desktop 실행 → 레포 루트에서 `docker compose up -d`
3. `python -m venv .venv` → 가상환경 켜기 → `pip install -r requirements.txt`

## 매번
1. `docker compose up -d` 
2. 가상환경 켜기
3. `streamlit run app/main.py` → http://localhost:8501 

## 화면
- 대시보드: 지표 5개, 서버별 완료율
- search: CVE·소프트웨어·CVSS·상태로 검색
- patch: 상태·담당자 변경 (이력 자동 기록)
- analysis: ②의 분석 쿼리

## 문제 해결
| 증상 | 해결 |
|---|---|
| Can't connect to MySQL server | docker compose up -d |
| failed to connect to the docker API | Docker Desktop 실행 후 재시도 |
