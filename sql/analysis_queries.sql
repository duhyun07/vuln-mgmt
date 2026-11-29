-- 담당 ② SQL 분석. MySQL 8.0 / utf8mb4
-- 모든 수치는 개발용 가짜 seed 기준. Q번호와 채점 문제 번호는 서로 다름.
USE vuln_mgmt;
SET NAMES utf8mb4;
SET @hostname = 'web-prod-01';
SET @min_cvss = 7.0;
SET @ubuntu_release = '24.04';
SET @min_days_overdue = 1;
SET @from_date = CURDATE() - INTERVAL 30 DAY;
SET @to_date = CURDATE() + INTERVAL 1 DAY;
SET @base_date = CURDATE();

-- Q1. 특정 서버의 취약점
-- catalog id: q1_system_vulnerabilities
-- 사용 기능: JOIN, LEFT JOIN, 파라미터, ORDER BY
-- 정의/NULL: 서버×CVE 조치 건 기준. CVSS NULL은 마지막, 담당자 NULL은 (미배정)으로 표시.
-- seed 기댓값: 4행 (seed 적재일 기준)
SELECT s.hostname, sw.name AS software, sv.cve_id, v.cvss_score,
       sv.status, COALESCE(st.name, '(미배정)') AS assignee, sv.due_date
FROM system_vulnerabilities sv
JOIN systems s ON s.system_id = sv.system_id
JOIN software sw ON sw.software_id = sv.software_id
JOIN vulnerabilities v ON v.cve_id = sv.cve_id
LEFT JOIN staff st ON st.staff_id = sv.assignee_id
WHERE s.hostname = @hostname
ORDER BY v.cvss_score IS NULL, v.cvss_score DESC, sv.cve_id;

-- Q2. CVSS 기준 이상 미해결 조치 건
-- catalog id: q2_high_risk_open
-- 사용 기능: WHERE, JOIN, COALESCE
-- 정의/NULL: open/in_progress만 포함. CVSS NULL은 점수 비교에서 제외하고 담당자 NULL은 (미배정)으로 표시.
-- seed 기댓값: 2행 (seed 적재일 기준)
SELECT v.cve_id, v.cvss_score, s.hostname, sv.status,
       COALESCE(st.name, '(미배정)') AS assignee
FROM system_vulnerabilities sv
JOIN vulnerabilities v ON v.cve_id = sv.cve_id
JOIN systems s ON s.system_id = sv.system_id
LEFT JOIN staff st ON st.staff_id = sv.assignee_id
WHERE sv.status IN ('open', 'in_progress') AND v.cvss_score >= @min_cvss
ORDER BY v.cvss_score DESC, s.hostname, v.cve_id;

-- Q3-가. 미해결이 있는 서버 수
-- catalog id: q3_servers_with_open
-- 사용 기능: COUNT(DISTINCT)
-- 정의/NULL: 서버 수이므로 COUNT(DISTINCT system_id). 미해결이 없으면 0.
-- seed 기댓값: 2대 (seed 적재일 기준)
SELECT COUNT(DISTINCT system_id) AS servers_with_open
FROM system_vulnerabilities
WHERE status IN ('open', 'in_progress');

-- Q3-나. 모든 서버 평균보다 미해결이 많은 서버
-- catalog id: q3_above_average_open
-- 사용 기능: LEFT JOIN, GROUP BY, HAVING, FROM절 서브쿼리
-- 정의/NULL: 채점 #7 기준: 평균에 0건 서버도 포함. 시스템이 없으면 결과 0행. COUNT(*)로 세지 않음.
-- seed 기댓값: web-prod-01 4건, 전체 평균 5/3 (seed 적재일 기준)
SELECT s.hostname, COUNT(sv.sv_id) AS unresolved_count
FROM systems s
LEFT JOIN system_vulnerabilities sv
  ON sv.system_id = s.system_id AND sv.status IN ('open', 'in_progress')
GROUP BY s.system_id, s.hostname
HAVING COUNT(sv.sv_id) > (
  SELECT AVG(t.cnt)
  FROM (
    SELECT s2.system_id, COUNT(sv2.sv_id) AS cnt
    FROM systems s2
    LEFT JOIN system_vulnerabilities sv2
      ON sv2.system_id = s2.system_id AND sv2.status IN ('open', 'in_progress')
    GROUP BY s2.system_id
  ) t
)
ORDER BY unresolved_count DESC, s.hostname;

-- Q4. Apache / OpenSSH 위험도 분포
-- catalog id: q4_software_distribution
-- 사용 기능: LEFT JOIN, GROUP BY, CASE, AVG
-- 정의/NULL: 릴리스별 서로 다른 CVE 수. 평균은 NULL 점수 제외. CVE가 없는 소프트웨어는 0건, 평균 NULL이며 미산정 CVE도 0건.
-- seed 기댓값: Apache 3건/평균6.47, OpenSSH 2건/평균7.50/미산정1건 (seed 적재일 기준)
SELECT sw.name AS software, COUNT(DISTINCT cps.cve_id) AS cve_count,
       ROUND(AVG(v.cvss_score), 2) AS avg_cvss,
       SUM(CASE WHEN v.cvss_score >= 9.0 THEN 1 ELSE 0 END) AS critical_cnt,
       SUM(CASE WHEN v.cvss_score >= 7.0 AND v.cvss_score < 9.0 THEN 1 ELSE 0 END) AS high_cnt,
       SUM(CASE WHEN v.cvss_score >= 4.0 AND v.cvss_score < 7.0 THEN 1 ELSE 0 END) AS medium_cnt,
       SUM(CASE WHEN v.cvss_score < 4.0 THEN 1 ELSE 0 END) AS low_cnt,
       SUM(CASE WHEN cps.cve_id IS NOT NULL AND v.cvss_score IS NULL THEN 1 ELSE 0 END) AS no_score_cnt
FROM software sw
LEFT JOIN cve_package_status cps
  ON cps.software_id = sw.software_id AND cps.ubuntu_release = @ubuntu_release
LEFT JOIN vulnerabilities v ON v.cve_id = cps.cve_id
WHERE sw.source_package IN ('apache2', 'openssh')
GROUP BY sw.software_id, sw.name
ORDER BY sw.name;

-- Q5. 기한을 넘긴 미해결 조치 건과 담당자
-- catalog id: q5_overdue_open
-- 사용 기능: DATEDIFF, COALESCE, LEFT JOIN
-- 정의/NULL: 기한 NULL 제외. open/in_progress만 미해결. 최소 초과 일수는 1 이상의 정수. 담당자 NULL은 (미배정).
-- seed 기댓값: 2행, 초과 일수 10/3 (seed 적재일 기준)
SELECT s.hostname, sv.cve_id, v.cvss_score, sv.status, sv.due_date,
       DATEDIFF(CURDATE(), sv.due_date) AS days_overdue,
       COALESCE(st.name, '(미배정)') AS assignee
FROM system_vulnerabilities sv
JOIN systems s ON s.system_id = sv.system_id
JOIN vulnerabilities v ON v.cve_id = sv.cve_id
LEFT JOIN staff st ON st.staff_id = sv.assignee_id
WHERE sv.status IN ('open', 'in_progress')
  AND sv.due_date < CURDATE()
  AND sv.due_date <= CURDATE() - INTERVAL @min_days_overdue DAY
ORDER BY days_overdue DESC, v.cvss_score DESC, s.hostname, sv.cve_id;

-- Q6. 서버별 패치 완료율
-- catalog id: q6_system_patch_rate
-- 사용 기능: LEFT JOIN, CASE, GROUP BY, NULLIF
-- 정의/NULL: risk_accepted 포함 전체 조치 건을 분모로 사용. 0건 서버는 total/patched=0, 완료율 NULL.
-- seed 기댓값: dev-01 100.0, web-prod-01 0.0, web-prod-02 33.3 (seed 적재일 기준)
SELECT s.hostname, COUNT(sv.sv_id) AS total_count,
       SUM(CASE WHEN sv.status = 'patched' THEN 1 ELSE 0 END) AS patched_count,
       ROUND(100 * SUM(CASE WHEN sv.status = 'patched' THEN 1 ELSE 0 END)
             / NULLIF(COUNT(sv.sv_id), 0), 1) AS patch_rate_pct
FROM systems s
LEFT JOIN system_vulnerabilities sv ON sv.system_id = s.system_id
GROUP BY s.system_id, s.hostname
ORDER BY s.hostname;

-- Q7. 기간별 패치 완료 건수
-- catalog id: q7_daily_patched
-- 사용 기능: DATE, 반열린 범위, GROUP BY
-- 정의/NULL: patched 상태만 집계. [시작일 00:00, 종료일 00:00) 범위. NULL 완료 시각 제외. 완료 없는 날은 행 없음.
-- seed 기댓값: seed 적재일 6/2/1일 전 각각 1건 (seed 적재일 기준)
SELECT DATE(patched_at) AS day, COUNT(*) AS patched_cnt
FROM system_vulnerabilities
WHERE status = 'patched'
  AND patched_at >= @from_date AND patched_at < @to_date
GROUP BY DATE(patched_at)
ORDER BY day;

-- 채점 #5. 기준일 이전 미해결 (3개 컬럼)
-- catalog id: q5_overdue_submission
-- 사용 기능: 날짜 파라미터, JOIN
-- 정의/NULL: Q5 상세 화면과 출력 규격이 다름. 기준일 파라미터 사용. NULL 기한 제외. 같은 기한은 hostname 순.
-- seed 기댓값: 2행 (seed 적재일 기준)
SELECT s.hostname, sv.cve_id, sv.due_date
FROM system_vulnerabilities sv
JOIN systems s ON s.system_id = sv.system_id
WHERE sv.status IN ('open', 'in_progress') AND sv.due_date < @base_date
ORDER BY sv.due_date, s.hostname, sv.cve_id;

-- 채점 #6-2. 미해결 집계 단위 비교
-- catalog id: q6_unresolved_units
-- 사용 기능: COUNT, DISTINCT
-- 정의/NULL: 조치 건 / CVE 종류 / 영향 서버는 다른 집계 단위. 미해결이 없으면 모두 0.
-- seed 기댓값: 5 / 5 / 2 (전체 상태의 9 / 5 / 3과 구분) (seed 적재일 기준)
SELECT COUNT(*) AS sv_count, COUNT(DISTINCT cve_id) AS cve_count,
       COUNT(DISTINCT system_id) AS server_count
FROM system_vulnerabilities
WHERE status IN ('open', 'in_progress');
