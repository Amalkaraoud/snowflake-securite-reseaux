-- Hunt 2: successful password-only logins (no second factor) from an IP that the
-- same user had never used before, outside the corporate range 192.0.2.0/24.
WITH firsts AS (
  SELECT USER_NAME, CLIENT_IP, MIN(EVENT_TIMESTAMP) AS first_seen
  FROM LOGIN_HISTORY WHERE IS_SUCCESS = 'YES'
  GROUP BY USER_NAME, CLIENT_IP
)
SELECT l.EVENT_TIMESTAMP AS event_time, l.USER_NAME AS user_name, l.CLIENT_IP AS client_ip,
       l.FIRST_AUTHENTICATION_FACTOR AS factor1,
       COALESCE(l.SECOND_AUTHENTICATION_FACTOR, '-') AS factor2,
       (SELECT COUNT(*) FROM LOGIN_HISTORY f
         WHERE f.CLIENT_IP = l.CLIENT_IP AND f.IS_SUCCESS = 'NO'
           AND f.EVENT_TIMESTAMP <= l.EVENT_TIMESTAMP
           AND julianday(f.EVENT_TIMESTAMP) >= julianday(l.EVENT_TIMESTAMP) - 30.0/1440) AS prior_failures
FROM LOGIN_HISTORY l
JOIN firsts f ON f.USER_NAME = l.USER_NAME AND f.CLIENT_IP = l.CLIENT_IP
WHERE l.IS_SUCCESS = 'YES'
  AND l.FIRST_AUTHENTICATION_FACTOR = 'PASSWORD'
  AND l.SECOND_AUTHENTICATION_FACTOR IS NULL
  AND l.CLIENT_IP NOT LIKE '192.0.2.%'
  AND l.EVENT_TIMESTAMP = f.first_seen
  AND f.first_seen > (SELECT date(MIN(EVENT_TIMESTAMP), '+7 days') FROM LOGIN_HISTORY)
ORDER BY l.EVENT_TIMESTAMP;
