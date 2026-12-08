-- Staging and exfiltration: CREATE TEMP STAGE -> COPY INTO @stage -> GET in one session.
-- Mandiant (10 June 2024) documented UNC5537 using exactly these statements.
-- LIMIT: this hunt sees only the single-session, temporary-stage chain. The Python
-- rule SF-04 also covers user/table stages, external URLs and a GET from another
-- session. NOT EXECUTED against a real Snowflake account.
SELECT q.session_id, q.user_name, l.client_ip,
       MIN(q.start_time) AS started, MAX(q.end_time) AS ended,
       COUNT_IF(q.query_text ILIKE 'CREATE%TEMP%STAGE%') AS temp_stages,
       COUNT_IF(q.query_type = 'UNLOAD')                AS copy_into,
       COUNT_IF(q.query_type = 'GET_FILES')             AS gets,
       SUM(q.rows_unloaded)                             AS rows_unloaded,
       ARRAY_AGG(q.query_text) WITHIN GROUP (ORDER BY q.start_time) AS statements
FROM snowflake.account_usage.query_history q
JOIN snowflake.account_usage.sessions s      ON s.session_id = q.session_id
JOIN snowflake.account_usage.login_history l ON l.event_id   = s.login_event_id
WHERE q.start_time >= DATEADD(day, -30, CURRENT_TIMESTAMP())
GROUP BY 1, 2, 3
HAVING temp_stages > 0 AND copy_into > 0 AND gets > 0
ORDER BY rows_unloaded DESC;
