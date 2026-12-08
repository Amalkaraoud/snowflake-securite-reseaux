-- Hunt 3: sessions that ran the UNC5537 sequence
--   CREATE TEMPORARY STAGE -> COPY INTO @stage -> GET @stage
-- reported with the volume unloaded and where the session came from.
SELECT q.SESSION_ID AS session_id, q.USER_NAME AS user_name, l.CLIENT_IP AS client_ip,
       MIN(q.START_TIME) AS started,
       SUM(q.QUERY_TEXT LIKE 'CREATE%TEMP%STAGE%') AS temp_stages,
       SUM(q.QUERY_TYPE = 'UNLOAD')                AS copy_into,
       SUM(q.QUERY_TYPE = 'GET_FILES')             AS gets,
       SUM(q.ROWS_UNLOADED)                        AS rows_unloaded
FROM QUERY_HISTORY q
JOIN SESSIONS s      ON s.SESSION_ID = q.SESSION_ID
JOIN LOGIN_HISTORY l ON l.EVENT_ID   = s.LOGIN_EVENT_ID
GROUP BY q.SESSION_ID, q.USER_NAME, l.CLIENT_IP
HAVING temp_stages > 0 AND copy_into > 0 AND gets > 0
ORDER BY rows_unloaded DESC;
