<!-- Copyright (c) 2025-2026 Lufox Digital GmbH -->
<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
<!-- Managed by agent: keep sections and order; edit content, not structure. Last updated: 2026-12-17 -->

# AGENTS.md -- Classes

## Overview

Call every Lufox-owned reusable GitHub Actions workflow at `@main`. Never pin it to a commit SHA or version tag, vendor a frozen copy, or add a check that enforces a pin. This applies to nested calls as well.

TYPO3 extension source code. Namespace: `Netresearch\NrPasskeysBe`. Follows PER-CS3.0 and PHPStan level 10.

## Key Files
| File | Purpose |
|------|---------|
| `Authentication/PasskeyAuthenticationService.php` | TYPO3 auth chain service (priority 80). Uses `GeneralUtility::makeInstance()` for deps. |
| `Configuration/ExtensionConfiguration.php` | Typed value object for extension settings |
| `Controller/LoginController.php` | Public endpoints: `/passkeys/login/options`, `/passkeys/login/verify` |
| `Controller/ManagementController.php` | Authenticated: register, list, rename, remove own passkeys |
| `Controller/AdminController.php` | Admin-only JSON API: list/revoke passkeys, update enforcement, send reminders |
| `Controller/AdminModuleController.php` | Backend module: admin dashboard with adoption stats and enforcement controls |
| `Controller/SudoModeController.php` | AJAX `/passkeys/sudo-mode/options`, `/verify` and `/totp` (not Sudo Mode routes themselves): passkey assertion or authenticator app code for TYPO3's Sudo Mode dialog, answers a single-use token |
| `Controller/JsonBodyTrait.php` | Shared JSON request body parsing for all controllers |
| `Utility/TranslationTrait.php` | Shared translation helper with fallback (uses $GLOBALS['LANG']) |
| `Controller/BackendUserTrait.php` | Extracts authenticated user from $GLOBALS['BE_USER'] as AuthenticatedUser DTO |
| `Domain/Dto/EnforcementStatus.php` | User's enforcement status, grace period, passkey ownership |
| `Domain/Dto/AdoptionStats.php` | Passkey adoption statistics per group |
| `Domain/Dto/GroupEnforcementInfo.php` | User group's enforcement configuration |
| `Domain/Dto/UserPasskeyStatus.php` | Backend user's passkey registration status |
| `Domain/Enum/EnforcementLevel.php` | Off, Encourage, Required, Enforced (backed string enum) |
| `Domain/Enum/CredentialDiscoverability.php` | Discoverability classification of a stored credential (backed enum) |
| `Domain/Enum/UserVerificationState.php` | Whether a stored passkey did user verification: Verified, Unverified, Unknown (stored as NULL, counts as able to pass the MFA challenge) |
| `Domain/Enum/AssertionPurpose.php` | Login, Sudo Mode or MFA: challenge context, user verification (always required for Sudo Mode and MFA) and log message of an assertion |
| `Domain/Model/Credential.php` | Plain PHP entity with `fromArray()`/`toArray()`, soft delete + revocation |
| `EventListener/InjectPasskeyLoginFields.php` | PSR-14: injects passkey fields into standard login form |
| `EventListener/InjectPasskeyBanner.php` | PSR-14: injects adoption banner for Encourage enforcement |
| `EventListener/InjectSudoModePasskey.php` | PSR-14: loads `SudoModePasskey.js` into the top backend document, where the core opens the Sudo Mode dialog, and passes it the challenge lifetime |
| `EventListener/VerifySudoModeWithPasskey.php` | PSR-14 `SudoModeVerifyEvent` (TYPO3 12.4.32/13.4.13+): accepts a Sudo Mode token in place of the password |
| `Form/Element/PasskeyInfoElement.php` | FormEngine element showing passkey info in user records |
| `Middleware/PasskeySetupInterstitial.php` | PSR-15: blocks navigation until passkey registered (Required level) |
| `Middleware/PublicRouteResolver.php` | PSR-15: resolves public (unauthenticated) routes |
| `Service/WebAuthnService.php` | Core WebAuthn ceremony logic (attestation + assertion) |
| `Service/AttestationService.php` | Registration ceremony (creating a passkey) |
| `Service/AssertionService.php` | Authentication ceremony (verifying a passkey) |
| `Service/WebAuthnCeremonyFactory.php` | Builds webauthn-lib ceremony objects |
| `Service/ChallengeService.php` | HMAC-signed challenge tokens with nonce replay protection |
| `Service/CredentialRepository.php` | Database CRUD via TYPO3 QueryBuilder |
| `Service/RateLimiterService.php` | Per-endpoint rate limiting + account lockout |
| `Service/SudoModeTokenService.php` | Single-use Sudo Mode token bound to user, session and claim, signed with its own context |
| `Service/SudoModeTotpService.php` | Checks a code for the Sudo Mode dialog with the core TOTP provider, which counts wrong attempts and locks itself |
| `Service/UserSessionService.php` | Ends the backend sessions of a user after a passkey is removed or revoked, also those in switch-user mode that the user started. The current session of the acting user always stays; it gets a new ID only when it belongs to the affected user |
| `Service/EnforcementService.php` | Evaluates enforcement level and grace period for a user |
| `Service/AdoptionStatsService.php` | Calculates adoption metrics for dashboard |
| `Service/ExtensionConfigurationService.php` | Reads extension configuration + centralized encryptionKey access |
| `Utility/TypeCastTrait.php` | Shared type coercion helpers: intVal(mixed), stringVal(mixed) |
| `UserSettings/PasskeySettingsPanel.php` | Passkey management panel: `render()` for the user settings of TYPO3 12 and 13 (`callUserFunction`, no DI), `renderForMfaPage()` for the edit page of the MFA provider (through `Utility/PasskeyPanelInterface.php`), `buildHtml()` for all |
| `UserSettings/PasskeySettingsPanelElement.php` | The same panel in the user settings of TYPO3 14 (FormEngine element with DI): builds its own route URLs and calls `PasskeySettingsPanel::buildHtml()`, so a new URL or check goes into both classes |
| `Command/RecoveryCommand.php` | CLI recovery command (Symfony Console) |
| `Widgets/` | Dashboard widgets + data providers; registered on TYPO3 v14.3+ only via guarded `Configuration/Services.Dashboard.php` |

## Examples (golden samples -- follow these patterns)
| Pattern | Reference |
|---------|-----------|
| Service with DI | `Service/ChallengeService.php` |
| Controller with JSON | `Controller/LoginController.php` |
| Auth service (no DI) | `Authentication/PasskeyAuthenticationService.php` |

## Setup
- `composer install` (tooling lands in `.Build/`; binaries in `.Build/bin/`)
- Architecture rules in `Tests/Architecture/ArchitectureTest.php` (phpat) run as part of `composer ci:test:php:phpstan` -- see `docs/ARCHITECTURE.md`

## Code style & conventions
- **PER-CS3.0** via php-cs-fixer (not PSR-12)
- `declare(strict_types=1)` in all files
- Namespace: `Netresearch\NrPasskeysBe\` (PSR-4 from Classes/)
- Use constructor DI via `Services.yaml` for all services/controllers
- **Exception**: `PasskeyAuthenticationService` uses `GeneralUtility::makeInstance()` (TYPO3 auth chain, no DI)
- **Exception**: `PasskeySettingsPanel` uses `GeneralUtility::makeInstance()` (TYPO3 callUserFunction, no DI)
- Shared traits: `JsonBodyTrait`, `BackendUserTrait` (Controller/); `TranslationTrait`, `TypeCastTrait` (Utility/)
- No Extbase models — `Credential` is a plain PHP class
- No ViewHelpers in this extension
- User enumeration prevention: dummy responses with randomized timing for unknown users
- Label sanitization: trimmed, max 128 chars
- All security-sensitive services inject `LoggerInterface` for audit logging
- Never log plaintext usernames -- use `ExtensionConfigurationService::hashUsername($username)` (HMAC-SHA256, key derived from the TYPO3 encryption key); the same method keys the lockout counters and tag. `RateLimiterService` writes the `identifier` of an exceeded limit (an IP address or a user uid) and the key of a failed `consumeRateLimit` lock to the log only through `hashClientIdentifier()`. Other log fields keep their value: `be_user_uid` holds the uid, `ip` the client address, and the `key` of a failed lockout lock (`lo_` or `lou_`) a value derived from `hashUsername()`. The per-endpoint rate-limit counter key (`rl_`, an IP or uid) stays a plain SHA-256 because it never reaches a log as it is. A plain `hash('sha256', $username)` is reversed by a list of candidate names

## Security & safety
- Use QueryBuilder with explicit restriction removal for credential queries
- HMAC-SHA256 for challenge tokens, constant-time comparison
- Nonce-based replay protection for challenges
- Rate limiting per IP per endpoint with atomic locking (LockFactory)
- Account lockout with dual counters: per-IP+username and per-username (distributed attack defense)
- Comprehensive audit logging on all security-sensitive operations
- Credential ownership verification before any mutation

## Build & tests
| Task | Command |
|------|---------|
| CGL check | `composer ci:test:php:cgl` |
| CGL fix | `composer ci:cgl` |
| PHPStan | `composer ci:test:php:phpstan` |
| Unit tests | `composer ci:test:php:unit` |

## PR/commit checklist
- [ ] `composer ci:test:php:cgl` passes
- [ ] `composer ci:test:php:phpstan` passes (PHPStan level 10)
- [ ] `composer ci:test:php:unit` passes
- [ ] TCA changes have matching SQL in `ext_tables.sql`
- [ ] No deprecated TYPO3 APIs
- [ ] Tested on TYPO3 ^12.4, ^13.4, and ^14.3

## When stuck
- Layering questions: `docs/ARCHITECTURE.md` + `Tests/Architecture/ArchitectureTest.php` (phpat rules are the enforced truth)
- WebAuthn semantics: `web-auth/webauthn-lib` sources in `.Build/vendor/web-auth/`
- TYPO3 API questions: prefer the version-lowest API that works on ^12.4 (see cross-version suppressions in `Build/phpstan.neon`)
- Root `AGENTS.md` for project-wide rules and commands
