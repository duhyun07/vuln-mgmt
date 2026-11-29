SELECT COUNT(*) AS sv_count, COUNT(DISTINCT cve_id) AS cve_count,
       COUNT(DISTINCT system_id) AS server_count
FROM system_vulnerabilities
WHERE status IN ('open', 'in_progress');
