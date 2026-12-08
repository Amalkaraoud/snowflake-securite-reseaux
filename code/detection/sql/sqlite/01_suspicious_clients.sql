-- Hunt 1: sessions opened by the client strings published as IOCs
-- (FROSTBITE self-identifies as "rapeflake"; DBeaver Ultimate on Windows Server 2022).
-- SQLite json_extract() plays the role of Snowflake's PARSE_JSON(...):APPLICATION.
SELECT s.CREATED_ON                                   AS created_on,
       s.USER_NAME                                    AS user_name,
       l.CLIENT_IP                                    AS client_ip,
       json_extract(s.CLIENT_ENVIRONMENT, '$.APPLICATION') AS application,
       json_extract(s.CLIENT_ENVIRONMENT, '$.OS')     AS os,
       s.AUTHENTICATION_METHOD                        AS auth
FROM SESSIONS s
JOIN LOGIN_HISTORY l ON l.EVENT_ID = s.LOGIN_EVENT_ID
WHERE lower(json_extract(s.CLIENT_ENVIRONMENT, '$.APPLICATION')) = 'rapeflake'
   OR (lower(json_extract(s.CLIENT_ENVIRONMENT, '$.APPLICATION')) = 'dbeaver_dbeaverultimate'
       AND json_extract(s.CLIENT_ENVIRONMENT, '$.OS') LIKE '%Server%')
ORDER BY s.CREATED_ON;
