-- Reconstruct everything a suspect IP did: logins (including failures) and every
-- statement run in the sessions it opened. Set the IP list from the hunts above.
SET suspect_ips = '203.0.113.61,198.51.100.23';

SELECT l.event_timestamp AS ts, 'LOGIN' AS source, l.user_name, l.client_ip,
       IFF(l.is_success = 'YES', 'login OK', 'login FAILED ' || l.error_code) AS detail
FROM snowflake.account_usage.login_history l
WHERE ARRAY_CONTAINS(l.client_ip::VARIANT, SPLIT($suspect_ips, ','))
UNION ALL
SELECT q.start_time, 'QUERY', q.user_name, l.client_ip, q.query_text
FROM snowflake.account_usage.query_history q
JOIN snowflake.account_usage.sessions s      ON s.session_id = q.session_id
JOIN snowflake.account_usage.login_history l ON l.event_id   = s.login_event_id
WHERE ARRAY_CONTAINS(l.client_ip::VARIANT, SPLIT($suspect_ips, ','))
ORDER BY ts;
