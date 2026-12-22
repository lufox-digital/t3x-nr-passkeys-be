-- Copyright (c) 2025-2026 Lufox Digital GmbH
-- SPDX-License-Identifier: GPL-2.0-or-later

-- Import once per test database. The credential only supplies a dashboard row.
-- @e2e_admin_username names the user whose password the admins below copy,
-- @e2e_mfa_required is the TSconfig of the users who must set up MFA.
SET @e2e_admin_username = 'admin';
SET @e2e_mfa_required = 'auth.mfa.required = 1';
START TRANSACTION;
INSERT INTO be_groups (title) VALUES ('E2E passkey enforcement');
INSERT INTO be_users (username, password, usergroup, passkey_nudge_until)
VALUES ('e2e_passkey_reminder', '!', LAST_INSERT_ID(), UNIX_TIMESTAMP() + 86400);
INSERT INTO be_users (username, password) VALUES ('e2e_passkey_management', '!');
INSERT INTO tx_nrpasskeysbe_credential (be_user, credential_id, public_key_cose, label)
VALUES (LAST_INSERT_ID(), 'e2e-admin-display-id', 'display-only', 'E2E management key');
-- An admin with an active TOTP provider, for the MFA bypass on a fresh browser
-- session. Copies the password of the user named admin, which must exist; the
-- secret is synthetic.
INSERT INTO be_users (username, password, admin, mfa)
SELECT 'e2e_passkey_totp', password, 1,
       '{"totp":{"secret":"JBSWY3DPEHPK3PXP","active":true,"attempts":0}}'
FROM be_users WHERE username = @e2e_admin_username AND deleted = 0 LIMIT 1;
-- An admin whose only second factor is an authenticator app, for the sudo mode
-- dialog (Tests/E2E/sudo-mode-totp.spec.ts).
INSERT INTO be_users (username, password, admin, mfa)
SELECT 'e2e_sudo_totp', password, 1,
       '{"totp":{"secret":"JBSWY3DPEHPK3PXP","active":true,"attempts":0}}'
FROM be_users WHERE username = @e2e_admin_username AND deleted = 0 LIMIT 1;
-- An admin who must set up MFA and has no provider yet, for the MFA provider
-- "Passkey" on the core setup page.
INSERT INTO be_users (username, password, admin, TSconfig)
SELECT 'e2e_passkey_mfa_setup', password, 1, @e2e_mfa_required
FROM be_users WHERE username = @e2e_admin_username AND deleted = 0 LIMIT 1;
-- e2e_passkey_mfa_module needs no MFA and chooses the passkey in the MFA
-- module of the backend (Tests/E2E/passkey-mfa-provider.spec.ts).
INSERT INTO be_users (username, password, admin, TSconfig)
SELECT 'e2e_passkey_mfa_module', password, 1, ''
FROM be_users WHERE username = @e2e_admin_username AND deleted = 0 LIMIT 1;
-- e2e_passkey_mfa_edit manages its passkeys on the edit page of the provider
-- (same spec).
INSERT INTO be_users (username, password, admin, TSconfig)
SELECT 'e2e_passkey_mfa_edit', password, 1, ''
FROM be_users WHERE username = @e2e_admin_username AND deleted = 0 LIMIT 1;
-- MFA diagnosis (Tests/E2E/mfa-diagnosis.spec.ts): a group that requires MFA
-- but allows only TOTP, with a non-admin whose only, locked provider is the
-- passkey (conflict "passkey not allowed"; the locked passkey is not offered,
-- so the conflict "locked provider" does not list it), and a group
-- that enforces passkeys while TOTP stays the recommended provider.
INSERT INTO be_groups (title, mfa_providers, TSconfig, passkey_enforcement, passkey_grace_period_days)
VALUES ('E2E MFA diagnosis', 'totp', @e2e_mfa_required, 'required', 14);
INSERT INTO be_users (username, password, usergroup, mfa)
VALUES ('e2e_mfa_diagnosis', '!', LAST_INSERT_ID(), '{"passkey":{"active":true,"attempts":3}}');
INSERT INTO be_groups (title, mfa_providers, TSconfig, passkey_enforcement)
VALUES ('E2E MFA recommended', 'totp,passkey', @e2e_mfa_required, 'required');
INSERT INTO be_users (username, password, usergroup)
VALUES ('e2e_mfa_recommended', '!', LAST_INSERT_ID());
-- A group that allows only the passkey, with a non-admin whose only active
-- provider is TOTP (conflict "active providers not offered").
INSERT INTO be_groups (title, mfa_providers)
VALUES ('E2E MFA not offered', 'passkey');
INSERT INTO be_users (username, password, usergroup, mfa)
VALUES ('e2e_mfa_not_offered', '!', LAST_INSERT_ID(), '{"totp":{"secret":"JBSWY3DPEHPK3PXP","active":true,"attempts":0}}');
-- Email confirmation of the MFA setup (Tests/E2E/email-confirmation.spec.ts):
-- two admins who must set up MFA, one with an email address and one without.
INSERT INTO be_users (username, password, admin, TSconfig, email)
SELECT 'e2e_email_confirmation', password, 1, @e2e_mfa_required, 'e2e-confirmation@example.test'
FROM be_users WHERE username = @e2e_admin_username AND deleted = 0 LIMIT 1;
INSERT INTO be_users (username, password, admin, TSconfig, email)
SELECT 'e2e_email_confirmation_none', password, 1, @e2e_mfa_required, ''
FROM be_users WHERE username = @e2e_admin_username AND deleted = 0 LIMIT 1;
COMMIT;
