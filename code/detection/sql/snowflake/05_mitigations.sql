-- Containment and hardening (as recommended by Snowflake, Mandiant and CISA, 2024).
-- 1. Contain the compromised account.
ALTER USER contractor_jsmith SET DISABLED = TRUE;          -- ends sessions, blocks logins
ALTER USER contractor_jsmith ABORT ALL QUERIES;
ALTER USER contractor_jsmith RESET PASSWORD;               -- force a new credential

-- 2. Network policy: only accept connections from trusted egress ranges.
CREATE NETWORK POLICY corp_only ALLOWED_IP_LIST = ('192.0.2.0/24');
ALTER ACCOUNT SET NETWORK_POLICY = corp_only;

-- 3. Authentication policy: human password users must enrol in MFA.
--    BEFORE applying: move service accounts to key-pair, enrol every human user and
--    reset any password that may be exposed. This forces ENROLMENT; it does not by
--    itself prove that a not-yet-enrolled account with a stolen password is refused.
--    NOT EXECUTED against a real Snowflake account.
CREATE AUTHENTICATION POLICY require_mfa
  MFA_ENROLLMENT = REQUIRED
  CLIENT_TYPES = ('SNOWFLAKE_UI', 'DRIVERS')
  AUTHENTICATION_METHODS = ('SAML', 'PASSWORD', 'KEYPAIR');
ALTER ACCOUNT SET AUTHENTICATION POLICY require_mfa;

-- 4. Machine accounts: no passwords at all.
ALTER USER bi_svc SET TYPE = SERVICE;
ALTER USER bi_svc SET RSA_PUBLIC_KEY = '<public key>';
ALTER USER bi_svc UNSET PASSWORD;

-- 5. Verify: who can still sign in with a password and no MFA?
SELECT name, type, has_password, has_mfa
FROM snowflake.account_usage.users
WHERE deleted_on IS NULL AND disabled = FALSE AND has_password AND NOT has_mfa;
