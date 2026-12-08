-- Successful password-only logins from an IP that is new for the user, outside
-- the trusted ranges. Replace the CIDR test with your own egress ranges.
WITH history AS (
  SELECT user_name, client_ip, MIN(event_timestamp) AS first_seen
  FROM snowflake.account_usage.login_history
  WHERE is_success = 'YES'
  GROUP BY 1, 2
)
SELECT l.event_timestamp, l.user_name, l.client_ip, l.reported_client_type,
       l.first_authentication_factor, l.second_authentication_factor
FROM snowflake.account_usage.login_history l
JOIN history h ON h.user_name = l.user_name AND h.client_ip = l.client_ip
WHERE l.is_success = 'YES'
  AND l.first_authentication_factor = 'PASSWORD'
  AND l.second_authentication_factor IS NULL
  AND l.event_timestamp = h.first_seen
  AND h.first_seen >= DATEADD(day, -90, CURRENT_TIMESTAMP())
  AND NOT l.client_ip LIKE '192.0.2.%'          -- trusted egress (example)
ORDER BY l.event_timestamp;

-- Root cause check: which human users can still sign in with a password and no MFA?
SELECT name, type, has_password, has_mfa, last_success_login, disabled
FROM snowflake.account_usage.users
WHERE deleted_on IS NULL AND has_password AND NOT has_mfa
ORDER BY last_success_login DESC;
