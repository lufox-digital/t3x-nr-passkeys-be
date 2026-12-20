<!-- Copyright (c) 2025-2026 Lufox Digital GmbH -->
<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Passkey as an MFA provider, MFA diagnosis and fixes in the admin module

- Date: 2026-12-19
- State: active
- Supersedes the policy of [ADR-0003](../../adr/0003-passkey-mfa-credit-after-session-creation.md) (see ADR-0004, written with part 1)

## Intent

With `BE.requireMfa` a backend user without an MFA provider is sent to the
TYPO3 MFA setup. That page lists only registered MFA providers. The
extension registers none, so the user can only set up TOTP, even when a
passkey would serve as the second factor. An installation that sets
`requireMfa = 1` and `recommendedMfaProvider = 'totp'` in
`config/system/additional.php` shows exactly this.

Administrators also cannot see in the passkey module how the MFA settings
and the passkey enforcement interact, where each value is set, or how to
resolve a conflict.

## Goals

1. A user who must set up MFA can choose between TOTP and a passkey.
2. The admin module shows the effective MFA settings, where each one is
   set, and the conflicts between them and the passkey enforcement.
3. For a conflict the administrator picks a goal. The module previews the
   changes, writes them and names what it wrote.

## Non-goals

- No second list of passkeys. A passkey is one thing: it signs in, and it
  counts as the second factor. (GitLab keeps passkeys and WebAuthn second
  factors apart, which users find confusing.)
- No change to the frontend login, no change to TYPO3 Core.
- The module does not edit TSconfig text. It shows the snippet.

## Anti-goals

- A passkey login that adds up to one factor. A passkey answered twice
  without user verification is one factor.
- A button that reports success while a file overrides the value it wrote.
- A way around the Install Tool permissions to switch MFA off.

## Constraints (measured)

- TYPO3 12.4, 13.4 and 14.3. `MfaProviderInterface::handleRequest()` takes
  `string $type` on 12.4 and `MfaViewType $type` on 13.4 and 14.3. The
  provider widens the parameter.
- While MFA is pending, `BackendUserAuthenticator` answers every AJAX
  route with 401. The WebAuthn ceremony therefore runs inside the core
  form round trip: `handleRequest()` renders options and a signed
  challenge token, JavaScript fills hidden fields, the core form posts to
  `activate()` or `verify()`.
- `evaluateMfaRequirements()` runs before `fetchGroupData()`. `isActive()`
  can therefore not read group permissions or TSconfig; it reads its own
  provider entry only, like the core TOTP provider reads its own record.
- `requireMfa` and `recommendedMfaProvider` on lufox.de come from
  `additional.php`. A write to `settings.php` does not change them.

## Approaches considered

1. **MFA provider `passkey` on the existing passkey table** (chosen). The
   core pages list it beside TOTP. Password and OAuth logins get a passkey
   challenge as their second factor; a passkey login is credited as today.
2. **Keep ADR-0003, only show TOTP better.** Leaves goal 1 open.
3. **A separate WebAuthn second factor with its own credentials** (the
   GitLab model). Rejected: two lists for one thing.

## Part 1: MFA provider "Passkey"

- Class `Authentication/Mfa/PasskeyMfaProvider`, tag `mfa.provider`,
  identifier `passkey`, `defaultProviderAllowed: true`,
  `after: 'totp'`, `before: 'recovery-codes'`.
- `isActive()`: the user chose the provider (entry `active` in
  `be_users.mfa`). It stays active without a passkey, so a revoked last
  passkey never turns the second factor off; the challenge page then says
  that no passkey is left, and removing the last passkey in the user
  settings is refused while the provider is active, whatever other MFA
  providers are active; the refusal tells the user to deactivate the
  provider first or to add a replacement passkey. A passkey alone
  activates nothing: the first draft
  counted every passkey, and the end-to-end suite showed that every
  password login of a passkey holder then asked for the passkey, also
  without `requireMfa` (14 of 64 tests failed). Decided on 2026-12-19,
  see ADR-0004.
- `isLocked()`: the property `attempts` reached 3, as in the core TOTP
  provider. `verify()` counts failures and resets the counter on success;
  `unlock()` resets it.
- `handleRequest(SETUP)`: for a user with a passkey, assertion options to
  confirm one of them; for a user without, registration options, a label
  field and hidden fields. Options and challenge token travel as data
  attributes. The ES module `MfaPasskey.js` is loaded through the
  PageRenderer (no inline script).
- `activate()`: the server decides by the passkey count. With a passkey it
  verifies an assertion with user verification; without one it verifies
  the attestation and stores the passkey. Then it writes the provider
  entry.
- `handleRequest(AUTH)` and `verify()`: assertion options for the user,
  new `AssertionPurpose::Mfa` (signing context `be-mfa`), user
  verification always required, so the second factor is never the same
  single factor as a passkey login without user verification.
- `handleRequest(EDIT)`: number of passkeys and a link to the passkey
  management in the user settings. `deactivate()` deletes the provider
  entry and keeps the passkeys; `update()` succeeds for an active
  provider, so the user can make it the default provider.
- The setup refuses a new passkey without user verification and asks the
  browser for it. It is refused in switch-user mode, where the setup page
  shows a notice instead of a ceremony.
- Only a refused passkey costs an attempt; an expired challenge, a failed
  nonce lock or a server error does not.
- On submit the script reloads the page when the options are older than
  half the challenge lifetime, because no AJAX route can refresh them.
- `PasskeyLoginCompletion` stays as it is. A user who chose the passkey has
  an active provider, so a user-verified passkey login is credited and
  skips the MFA challenge, as long as `skipMfaOnPasskeyAuth` is enabled and
  no MFA provider of the user is locked. A passkey user who has not chosen it is sent to
  the MFA setup once and confirms the passkey there.
- ADR-0004 supersedes the policy of ADR-0003.

## Part 2: Diagnosis in the admin module

A new view "MFA" in the passkey admin module (admins only) lists:

| Setting | Source shown |
|---|---|
| `BE.requireMfa`, `BE.recommendedMfaProvider` | `settings.php` or "overridden at runtime" (value in `settings.php` differs from the effective value) |
| `auth.mfa.required`, `auth.mfa.disableProviders`, `auth.mfa.recommendedProvider` | per group TSconfig |
| `mfa_providers` of each group | group record |
| `skipMfaOnPasskeyAuth`, `disablePasswordLogin`, `userVerification` | extension configuration |
| passkey enforcement per group | group record |

Conflicts, each with its effect in one sentence:

1. The provider `passkey` is disabled by TSconfig or missing from the
   `mfa_providers` of a non-admin group, and either MFA is required or the
   MFA step asks the user for the passkey first. The MFA step asks for the
   user's default provider if it is active, else for the first active one.
   Users for whom MFA is required see TOTP only on the setup page. A user
   whose MFA step asks for the passkey cannot sign in, because the core MFA
   controller accepts only an allowed provider; with `skipMfaOnPasskeyAuth`
   on, such a user can still sign in with a passkey login.
2. The recommended provider is not `passkey` while a group enforces
   passkeys: those users set up TOTP first and a passkey afterwards.
3. Users with a locked MFA provider: their passkey login does not count
   as the second factor, so they must answer the challenge of an unlocked
   provider until they unlock the locked one in their own MFA settings. An
   administrator can only deactivate a provider in the user record.
4. `skipMfaOnPasskeyAuth` is off while MFA is required: passkey users
   answer a second passkey prompt after each passkey login.
5. A value the module would change is overridden at runtime.

## Part 3: Fix with preview

- The administrator picks a goal:
  - "Passkey counts as second factor": `BE.recommendedMfaProvider = passkey`,
    `passkey` added to `mfa_providers` of the non-admin groups that list
    providers, TSconfig snippet for `disableProviders` where needed.
  - "Passkey enforcement for group X": enforcement level and grace days.
- Preview: path, old value, new value, target. After saving, the module
  lists what it wrote.
- System settings via `ConfigurationManager` into `settings.php`,
  extension settings via `ExtensionConfiguration`: system maintainers
  only. Group records via `DataHandler`: admins.
- A value overridden at runtime, or a `settings.php` that is not
  writable, gets the PHP snippet instead of a write.
- Writes are confirmed in sudo mode where the core provides it.

### Decisions taken while building part 3

- Groups whose `mfa_providers` is empty stay unchanged. The core allows a
  user the union of the lists of the user record and all its groups, and
  `BackendUserAuthentication::check('mfa_providers', …)` finds nothing in an
  empty list; only administrators pass without the list. An empty group
  therefore grants no provider, and adding `passkey` there would grant one
  where the group grants none today. The preview lists such groups as
  "Left unchanged" and names the users who stay without the passkey.
- "Non-admin groups" means every backend group: `be_groups` has no admin
  flag, and administrators pass the provider check without any list.
- The goal "second factor" also turns on `skipMfaOnPasskeyAuth` when it is
  off; without it a passkey login does not count as the second factor.
- The extension setting is written through
  `ConfigurationManager::setLocalConfigurationValuesByPathValuePairs()` at
  `EXTENSIONS/nr_passkeys_be/skipMfaOnPasskeyAuth`, in one write with
  `BE/recommendedMfaProvider`, not through `ExtensionConfiguration::set()`:
  that method is `@internal` and replaces the whole extension array.
  `ConfigurationManager` itself is marked `@internal` at class level on
  12.4, 13.4 and 14.3; the core has no public API for writing
  `settings.php`, and the setting writer of the install tool uses this one.
- The grace period is validated (1 to 365 days) and written only for the
  level "Required", as the TCA shows the field only there.
- The confirmation route asks for sudo mode with the group
  `be.userManagement` and the lifetime `veryShort`, the group the core uses
  for `be_groups.mfa_providers`, so that the DataHandler save after it needs
  no second dialog.
- Stale preview: the confirmation carries a SHA-256 over the request and
  every change (target, record, path, old value, new value, disposition,
  reason). The module computes the plan again and writes nothing when the
  hash differs. A change by someone else in the moment between that check
  and the write is not detected.
- Groups are written first, in one DataHandler run, then the settings. Each
  value is read back and reported as written only when it equals the new
  value.

## Delivery

Three stacked draft pull requests, part 1 first. An installation that
sets the recommended provider in `additional.php` changes it to `passkey`
after the release of part 1.

## Left to the builder

- Wording of labels and the setup instructions.
- Layout of the module views (TYPO3 backend look).
