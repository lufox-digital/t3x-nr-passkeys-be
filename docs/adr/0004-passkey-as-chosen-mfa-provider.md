<!-- Copyright (c) 2025-2026 Lufox Digital GmbH -->
<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# ADR-0004: Passkey as an MFA Provider the User Chooses

- **Status:** Accepted
- **Date:** 2026-12-19
- **Supersedes:** the policy part of ADR-0003 ("a passkey never replaces
  setting up an MFA provider")

## Context

ADR-0003 credits a verified passkey login towards MFA only for users who
already have an active MFA provider. With `BE.requireMfa` the Core sends
every other user to the MFA setup, and TYPO3 ships TOTP and recovery codes
as providers. A user who signs in with a passkey therefore had to set up
TOTP as well. On an installation that requires MFA and recommends TOTP,
that setup page offered nothing else, and users could not choose the
passkey they already had.

ADR-0003 rejected an own MFA provider "Passkey" for two reasons:

1. It would appear as a provider users can pick.
2. A registered passkey would satisfy `requireMfa` on its own, so the
   password login of a passkey user would have no second factor.

Two observations reopen the decision:

- Reason 1 is what users ask for: the choice between TOTP and a passkey on
  the MFA setup page.
- Reason 2 holds only for a provider that counts as fulfilled without a
  ceremony. A provider whose verification asks the user's passkey with user
  verification is a real second factor after a password login.

A first draft counted the provider as active for every user who has a
passkey. The end-to-end suite showed the consequence: on an installation
without `requireMfa`, every password login of a passkey holder asked for
the passkey. A user at a device without the passkey and without TOTP or
recovery codes could no longer sign in with the password.

## Decision

The extension registers the MFA provider `passkey`
(`Classes/Authentication/Mfa/PasskeyMfaProvider.php`, DI tag
`mfa.provider`), sorted after TOTP and before the recovery codes.

- **One passkey list.** The provider stores no credentials. It uses the
  passkeys of the passkey management. Its MFA entry in `be_users.mfa`
  holds only `active`, `attempts` and `lastUsed`. The list has two places
  with the same panel (`PasskeySettingsPanel`, `PasskeyManagement.js`): the user
  settings and the edit page of the provider.
- **Active only after the user chose it.** `isActive()` reads the entry
  `active` only. A passkey registered in the user settings is no second
  factor until the user chooses "Passkey" on an MFA page. Installations
  without `requireMfa` keep their behaviour.
- **Active until deactivated, also without a passkey.** When the last
  passkey of a user who chose the provider is deleted or revoked, the
  provider stays active, and a password login asks for a passkey. It fails
  closed: losing the passkey never drops the second factor silently. The
  user signs in with another active provider, such as recovery codes, or an
  administrator deactivates the provider in the user record. The challenge
  page then says that no passkey is left. Removing the last passkey in the
  passkey management is refused while the provider is active, whatever other
  MFA providers are active (`PasskeyMfaChoice::isChosen()`,
  `ManagementController::removeAction()`). Another active provider is no
  safe way out: the core may not offer it at the challenge (group field
  `mfa_providers`, TSconfig `auth.mfa.disableProviders`), and recovery
  codes run out, one per login. The refusal names the MFA provider
  "Passkey" and tells the user to add a replacement passkey first or to
  deactivate the provider. When `disablePasswordLogin` or a group
  enforcement of Required or Enforced also protects the last passkey, the
  policy message is returned instead.
- **A passkey that passes the challenge stays.** The MFA challenge always
  requires user verification, so a passkey whose stored flag `user_verified`
  is 0 cannot pass it. While the provider is active,
  `CredentialRepository::removeOwnedWithResult()` refuses to remove a passkey
  with the flag 1 or NULL when no other active passkey of the user has the
  flag 1 or NULL, inside the
  locked transaction that counts the remaining passkeys. The refusal tells the
  user to register a passkey with PIN or biometric first, or to deactivate the
  provider; it also holds when a policy protects passkeys, because the policy
  counts passkeys without asking whether they pass the challenge.
- **The flag comes from the authenticator data.** A registration stores the
  user verification bit (1 or 0). An assertion with the bit stores 1, from
  any purpose (login, sudo mode, MFA); an assertion without it changes
  nothing, because it says nothing about what the authenticator can do. NULL
  means unknown: it covers passkeys stored before the flag existed and counts
  as able to pass. A touch-only passkey stored before the flag existed
  therefore stays unknown until it is used with PIN or biometric, and the
  rule cannot recognise it.
- **Setup confirms or registers.** A user who has a passkey confirms one of
  them with user verification. A user without one registers the first
  passkey there. The server decides which of the two applies.
- **Verification always requires user verification.** The new
  `AssertionPurpose::Mfa` (`be-mfa`) requires it regardless of the
  `userVerification` setting, and its value goes into the signing context
  of the challenge token. A login or sudo mode challenge cannot answer the
  MFA challenge, and the reverse. Three failed verifications lock the
  provider, as with TOTP.
- **Deactivation keeps the passkeys.** Deactivating the provider deletes
  its MFA entry. Removing a passkey stays in the passkey management, which the
  edit page of the provider shows as well. A change there goes through the
  AJAX routes of the passkey management with their sudo mode and their
  refusals. The Core form around the panel gets no field from it, and
  `update()` stores nothing.
- **The ceremony travels in the Core form.** While MFA is pending, the
  Core answers AJAX routes with 401. `handleRequest()` therefore renders
  the options and a signed challenge token into the Core setup and
  challenge forms, and `MfaPasskey.js` posts the browser's answer in
  hidden fields.

The mechanism of ADR-0003 stays. `PasskeyLoginCompletion::mayCreditMfa()`
is unchanged: a user who chose the passkey has an active provider, so a
user-verified passkey login is credited and skips the MFA challenge, as
long as `skipMfaOnPasskeyAuth` is enabled and no MFA provider of the user
is locked.

## Consequences

### Positive

- The MFA setup page offers the passkey beside TOTP, and a passkey user
  sets up no extra factor.
- The password login of a user who chose the passkey keeps a second
  factor: the passkey with user verification.
- An update of the extension changes no login on installations without
  `requireMfa`.

### Negative

- With `requireMfa`, a passkey user who has not chosen the passkey yet is
  sent to the MFA setup once, also after a passkey login. There the user
  confirms the passkey.
- A passkey without user verification, for example a security key without
  PIN, cannot be the second factor. The setup refuses to register such a
  passkey, whatever the `userVerification` setting says. Passkeys
  registered in the passkey management follow that setting, so one of them can
  be such a key. The extension stores whether each passkey did user
  verification, and the removal of the last passkey that passes the
  challenge is refused. A user who has only passkeys with an unknown flag
  (stored before the flag existed) is not protected from keeping a
  touch-only key until that key has been used with PIN or biometric.
- With `requireMfa`, the Core sends a user without any provider to the MFA
  setup right after the password login, before a second factor exists.
  Someone who knows only the password can register their own passkey there.
  Unlike a TOTP secret, that passkey signs in without the password and keeps
  working after the user changes the password. Without this provider the
  same person reaches the same result in two steps: set up TOTP, then
  register a passkey in the user settings, which asks for no password
  again. So the provider shortens an existing path and adds no new one.
  Offering the passkey on the setup page only to users who already have one
  would remove the shortcut, but it would also remove the choice between
  TOTP and passkey for new users, which is the reason for this decision. The
  user sees the active provider on the next login, and an administrator
  revokes the passkey in the passkeys module.
- The setup is refused while an administrator impersonates the user, as
  every other passkey registration of the extension is; the setup page then
  shows a notice and starts no browser ceremony.
- Only a refused passkey costs an MFA attempt. An expired challenge, a
  failed nonce lock or a database error does not count towards the lock.
- An administrator who revokes the last passkey of a user who chose the
  provider must also deactivate the provider in the user record, or the
  user can sign in only with another active provider.
- `isActive()` runs before the Core loads the group data. It cannot see
  whether TSconfig `auth.mfa.disableProviders` or the group permission
  `mfa_providers` disables the provider for the user. If an administrator
  disables the provider for a user whose only active provider it is, the
  Core MFA challenge refuses the request with "No active MFA provider was
  found!" (`InvalidArgumentException` 1611879242 in
  `MfaController::handleRequest()`, TYPO3 v14.3.14).

### Alternatives Considered

- **The provider ends with the last passkey.** Requiring a passkey in
  `isActive()` lets a revoked or deleted last passkey turn the second factor
  off without anybody deciding it. Rejected in favour of failing closed.
- **Every passkey counts as second factor at once.** No extra step, but
  every password login of a passkey holder asks for the passkey on every
  installation, and users without another factor lose the password as a
  fallback.
- **Keep ADR-0003 and only change the recommended provider.** Does not
  help: TOTP and recovery codes are the only providers the Core offers.
