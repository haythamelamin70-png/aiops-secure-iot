-- Useful queries against the AIOps IoT database (work on SQLite and PostgreSQL).
-- SQLite:  sqlite3 data/aiops_iot.db < database/sample_queries.sql

-- 1. Fleet status with authentication state and firmware
SELECT d.device_id, d.zone, d.status, d.health_score, d.current_firmware, a.auth_state, a.total_failures
FROM devices d LEFT JOIN authentication_status a ON a.device_id = d.device_id
ORDER BY d.health_score;

-- 2. Latest reading per device
SELECT r.device_id, r.recorded_at, r.temperature_c, r.humidity_pct, r.battery_pct, r.vibration_mm_s, r.anomaly_flag
FROM sensor_readings r
JOIN (SELECT device_id, MAX(recorded_at) AS t FROM sensor_readings GROUP BY device_id) last
  ON last.device_id = r.device_id AND last.t = r.recorded_at;

-- 3. Anomaly rate per device
SELECT device_id, COUNT(*) AS readings, SUM(CASE WHEN anomaly_flag THEN 1 ELSE 0 END) AS anomalies,
       ROUND(100.0 * SUM(CASE WHEN anomaly_flag THEN 1 ELSE 0 END) / COUNT(*), 1) AS anomaly_pct
FROM sensor_readings GROUP BY device_id ORDER BY anomaly_pct DESC;

-- 4. Open alerts by severity and category
SELECT severity, category, COUNT(*) AS n FROM alerts WHERE status = 'open'
GROUP BY severity, category ORDER BY severity, n DESC;

-- 5. Failed authentication attempts (security audit trail)
SELECT device_id, reason, source_ip, COUNT(*) AS attempts, MIN(timestamp) AS first_seen, MAX(timestamp) AS last_seen
FROM auth_events WHERE success = false GROUP BY device_id, reason, source_ip ORDER BY attempts DESC;

-- 6. Devices running vulnerable or unapproved firmware
SELECT d.device_id, d.device_type, d.current_firmware, f.is_approved, f.is_vulnerable, f.cve_ids
FROM devices d LEFT JOIN firmware_versions f
  ON f.device_type = d.device_type AND f.version = d.current_firmware
WHERE f.id IS NULL OR f.is_vulnerable OR NOT f.is_approved;

-- 7. Pending maintenance recommendations
SELECT priority, device_id, action, reason, source FROM maintenance_recommendations
WHERE status = 'pending' ORDER BY CASE priority WHEN 'urgent' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END;

-- 8. Agent run history
SELECT id, started_at, mode, trigger, status, risk_level, summary FROM agent_runs ORDER BY id DESC LIMIT 10;
