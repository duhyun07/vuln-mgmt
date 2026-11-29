SELECT s.hostname, sv.cve_id, sv.due_date
FROM system_vulnerabilities sv
JOIN systems s ON s.system_id = sv.system_id
WHERE sv.status IN ('open', 'in_progress') AND sv.due_date < %s
ORDER BY sv.due_date, s.hostname, sv.cve_id;
