SELECT s.hostname, COUNT(sv.sv_id) AS total_count,
       SUM(CASE WHEN sv.status = 'patched' THEN 1 ELSE 0 END) AS patched_count,
       ROUND(100 * SUM(CASE WHEN sv.status = 'patched' THEN 1 ELSE 0 END)
             / NULLIF(COUNT(sv.sv_id), 0), 1) AS patch_rate_pct
FROM systems s
LEFT JOIN system_vulnerabilities sv ON sv.system_id = s.system_id
GROUP BY s.system_id, s.hostname
ORDER BY s.hostname;
