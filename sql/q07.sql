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
