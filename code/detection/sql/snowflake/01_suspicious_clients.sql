-- Run as a role with access to SNOWFLAKE.ACCOUNT_USAGE (e.g. ACCOUNTADMIN or a
-- role granted the GOVERNANCE_VIEWER / SECURITY_VIEWER database roles).
-- Based on the IOC hunting guidance Snowflake published on 30 May / 2 June 2024.
SELECT s.created_on, s.user_name, l.client_ip,
       PARSE_JSON(s.client_environment):APPLICATION::STRING AS application,
       PARSE_JSON(s.client_environment):OS::STRING          AS os,
       s.authentication_method
FROM snowflake.account_usage.sessions s
JOIN snowflake.account_usage.login_history l
  ON l.event_id = s.login_event_id
WHERE s.created_on >= DATEADD(day, -365, CURRENT_TIMESTAMP())
  AND (PARSE_JSON(s.client_environment):APPLICATION::STRING ILIKE '%rapeflake%'
       OR (PARSE_JSON(s.client_environment):APPLICATION::STRING = 'DBeaver_DBeaverUltimate'
           AND PARSE_JSON(s.client_environment):OS::STRING = 'Windows Server 2022'))
ORDER BY s.created_on;
