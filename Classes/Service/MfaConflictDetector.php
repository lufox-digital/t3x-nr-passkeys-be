<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Service;

use Netresearch\NrPasskeysBe\Domain\Dto\MfaAffectedUser;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaConflictFinding;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaGroupSettings;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaSetting;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaSettingOrigin;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaSystemPolicy;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaUserFacts;
use Netresearch\NrPasskeysBe\Domain\Enum\EnforcementLevel;
use Netresearch\NrPasskeysBe\Domain\Enum\MfaConflict;
use Netresearch\NrPasskeysBe\Domain\Enum\MfaSettingSource;
use TYPO3\CMS\Core\Utility\GeneralUtility;

use function array_keys;
use function array_values;
use function in_array;

/**
 * Finds the MFA conflicts of the admin module's MFA view in collected facts.
 *
 * Holds no state and reads nothing: MfaDiagnosisService collects the facts.
 * The rules mirror the TYPO3 core (12.4, 13.4, 14.3):
 *
 * - MFA required: BackendUserAuthentication::isMfaSetupRequired(). TSconfig
 *   auth.mfa.required overrules BE.requireMfa; requireMfa 1 means all users,
 *   2 non-admins, 3 admins, 4 system maintainers.
 * - Allowed providers: AbstractMfaController::initializeMfaConfiguration().
 *   check('mfa_providers') is true for admins and otherwise needs the provider
 *   in the union of the groups' mfa_providers; TSconfig
 *   auth.mfa.disableProviders removes it for everyone, admins included.
 * - Recommended provider: AbstractMfaController::getRecommendedProvider().
 *   TSconfig auth.mfa.recommendedProvider first, then BE.recommendedMfaProvider,
 *   each only if allowed and accepted as default provider. Shown on the MFA
 *   setup, which MfaSetupController opens only while the user has no active
 *   provider.
 * - MFA step: AbstractUserAuthentication::evaluateMfaRequirements() asks for
 *   the provider of MfaProviderRegistry::getFirstAuthenticationAwareProvider()
 *   whenever the user has an active provider, required or not, and
 *   MfaController refuses a provider the user is not allowed to use, before
 *   it renders any alternative provider. The detector reports a user whose
 *   first provider is not allowed: the passkey as PasskeyNotAllowed, any other
 *   provider as ActiveProviderNotOffered.
 * - Locked provider: PasskeyLoginCompletion::mayCreditMfa() counts only the
 *   providers the core offers the user, so a locked provider that is not
 *   allowed is no conflict.
 *
 * A conflict that applies to users is reported only when at least one active
 * user is affected.
 */
final readonly class MfaConflictDetector
{
    private const USER_VERIFICATION_REQUIRED = 'required';

    /**
     * @param array<int, MfaGroupSettings> $groups Keyed by uid
     * @param list<MfaUserFacts>           $users
     *
     * @return list<MfaConflictFinding>
     */
    public function detect(MfaSystemPolicy $policy, array $groups, array $users): array
    {
        $findings = [];

        if (isset($policy->providers[MfaConflict::PASSKEY_PROVIDER])) {
            $findings[] = $this->findPasskeyNotAllowed($policy, $groups, $users);
            $findings[] = $this->findRecommendedProviderNotPasskey($policy, $groups, $users);
        }

        $findings[] = $this->findFirstProviderNotOffered($policy, $users);
        $findings[] = $this->findLockedProviders($policy, $users);
        $findings[] = $this->findPasskeyLoginNotCredited($policy, $users);
        $findings[] = $this->findPasskeyLoginNeedsUserVerification($policy, $users);
        $findings[] = $this->findRuntimeOverrides($policy);
        $findings[] = $this->findEmailConfirmationWithoutAddress($policy, $users);

        $result = [];

        foreach ($findings as $finding) {
            if ($finding instanceof MfaConflictFinding) {
                $result[] = $finding;
            }
        }

        return $result;
    }

    public function isMfaRequired(MfaUserFacts $user, MfaSystemPolicy $policy): bool
    {
        $required = $user->mergedTsConfig->requiredFlag();

        if ($required !== null) {
            return $required;
        }

        $level = $policy->requireMfaLevel();

        if ($level <= 1) {
            return $level === 1;
        }

        return $level === 2 && !$user->isAdmin || $level === 3 && $user->isAdmin || $level === 4 && $user->isSystemMaintainer;
    }

    /**
     * @return list<string>
     */
    public function allowedProviders(MfaUserFacts $user, MfaSystemPolicy $policy): array
    {
        $allowed = [];

        foreach (array_keys($policy->providers) as $identifier) {
            $permitted = $user->isAdmin || GeneralUtility::inList($user->groupMfaProviders, $identifier);

            if ($permitted && !$user->mergedTsConfig->disables($identifier)) {
                $allowed[] = $identifier;
            }
        }

        return $allowed;
    }

    /**
     * @param list<string> $allowedProviders
     */
    public function recommendedProvider(MfaUserFacts $user, MfaSystemPolicy $policy, array $allowedProviders): ?string
    {
        foreach ([$user->mergedTsConfig->recommendedProvider ?? '', $policy->recommendedMfaProvider->effectiveValue] as $candidate) {
            if ($this->isValidRecommendation($candidate, $policy, $allowedProviders)) {
                return $candidate;
            }
        }

        return null;
    }

    /**
     * @param array<int, MfaGroupSettings> $groups
     * @param list<MfaUserFacts>           $users
     */
    private function findPasskeyNotAllowed(MfaSystemPolicy $policy, array $groups, array $users): ?MfaConflictFinding
    {
        $affected = [];
        $origins  = [];

        foreach ($users as $user) {
            $allowed = $this->allowedProviders($user, $policy);

            if (in_array(MfaConflict::PASSKEY_PROVIDER, $allowed, true)) {
                continue;
            }

            $candidate = new MfaAffectedUser($user, $allowed, $this->recommendedProvider($user, $policy, $allowed) ?? '');

            // The MFA step asks for the passkey first whether MFA is required or not.
            if (!$candidate->isPasskeyChallengedButNotAllowed() && !$this->isMfaRequired($user, $policy)) {
                continue;
            }

            $affected[] = $candidate;

            if ($user->mergedTsConfig->disables(MfaConflict::PASSKEY_PROVIDER)) {
                foreach ($this->groupsOf($user, $groups) as $group) {
                    $conditional = $group->tsConfig->isConditional('disableProviders');

                    if ($group->tsConfig->disables(MfaConflict::PASSKEY_PROVIDER) || $conditional) {
                        $origins = self::withOrigin(
                            $origins,
                            new MfaSettingOrigin(
                                MfaSettingSource::GroupTsConfig,
                                'auth.mfa.disableProviders',
                                $group->uid,
                                $group->title,
                                $conditional && !$group->tsConfig->disables(MfaConflict::PASSKEY_PROVIDER),
                            ),
                        );
                    }
                }

                $conditional = $user->ownTsConfig->isConditional('disableProviders');

                if ($user->ownTsConfig->disables(MfaConflict::PASSKEY_PROVIDER) || $conditional) {
                    $origins = self::withOrigin(
                        $origins,
                        new MfaSettingOrigin(
                            MfaSettingSource::UserTsConfig,
                            'auth.mfa.disableProviders',
                            $user->uid,
                            $user->username,
                            $conditional && !$user->ownTsConfig->disables(MfaConflict::PASSKEY_PROVIDER),
                        ),
                    );
                }

                if (!$this->recordTsConfigDisablesPasskey($user, $groups)) {
                    $origins = self::withOrigin(
                        $origins,
                        new MfaSettingOrigin(MfaSettingSource::GlobalTsConfig, 'auth.mfa.disableProviders'),
                    );
                }
            }

            if (!$user->isAdmin && !GeneralUtility::inList($user->groupMfaProviders, MfaConflict::PASSKEY_PROVIDER)) {
                foreach ($this->groupsOf($user, $groups) as $group) {
                    $origins = self::withOrigin(
                        $origins,
                        new MfaSettingOrigin(MfaSettingSource::GroupRecord, 'mfa_providers', $group->uid, $group->title),
                    );
                }
            }
        }

        return $affected === [] ? null : new MfaConflictFinding(MfaConflict::PasskeyNotAllowed, array_values($origins), $affected);
    }

    /**
     * @param array<int, MfaGroupSettings> $groups
     * @param list<MfaUserFacts>           $users
     */
    private function findRecommendedProviderNotPasskey(
        MfaSystemPolicy $policy,
        array $groups,
        array $users,
    ): ?MfaConflictFinding {
        $affected = [];
        $origins  = [];

        foreach ($users as $user) {
            // An unknown level (invalid group value) is not checked. A user with
            // an active provider never reaches the MFA setup that recommends.
            if (!$user->enforcement instanceof EnforcementLevel || $user->enforcement->severity() < EnforcementLevel::Required->severity() || !$this->isMfaRequired($user, $policy) || $user->activeProviders !== []) {
                continue;
            }

            $allowed     = $this->allowedProviders($user, $policy);
            $recommended = $this->recommendedProvider($user, $policy, $allowed);

            // Without the passkey allowed, PasskeyNotAllowed applies instead.
            if ($recommended === null || $recommended === MfaConflict::PASSKEY_PROVIDER || !in_array(MfaConflict::PASSKEY_PROVIDER, $allowed, true)) {
                continue;
            }

            $affected[] = new MfaAffectedUser($user, $allowed, $recommended);

            // Only the groups that decide the level, as MfaDiagnosisService resolves it.
            foreach ($user->enforcementGroupUids as $uid) {
                $group = $groups[$uid] ?? null;

                if (!$group instanceof MfaGroupSettings) {
                    continue;
                }

                $level = EnforcementLevel::tryFrom($group->enforcement);

                if ($level instanceof EnforcementLevel && $level->severity() >= EnforcementLevel::Required->severity()) {
                    $origins = self::withOrigin(
                        $origins,
                        new MfaSettingOrigin(
                            MfaSettingSource::GroupRecord,
                            'passkey_enforcement',
                            $group->uid,
                            $group->title,
                        ),
                    );
                }
            }

            if ($recommended === ($user->mergedTsConfig->recommendedProvider ?? '')) {
                foreach ($this->groupsOf($user, $groups) as $group) {
                    $certain = $group->tsConfig->recommendedProvider === $recommended;

                    if ($certain || $group->tsConfig->isConditional('recommendedProvider')) {
                        $origins = self::withOrigin(
                            $origins,
                            new MfaSettingOrigin(
                                MfaSettingSource::GroupTsConfig,
                                'auth.mfa.recommendedProvider',
                                $group->uid,
                                $group->title,
                                !$certain,
                            ),
                        );
                    }
                }

                $certain = $user->ownTsConfig->recommendedProvider === $recommended;

                if ($certain || $user->ownTsConfig->isConditional('recommendedProvider')) {
                    $origins = self::withOrigin(
                        $origins,
                        new MfaSettingOrigin(
                            MfaSettingSource::UserTsConfig,
                            'auth.mfa.recommendedProvider',
                            $user->uid,
                            $user->username,
                            !$certain,
                        ),
                    );
                }

                if (!$this->recordTsConfigRecommends($user, $groups, $recommended)) {
                    $origins = self::withOrigin(
                        $origins,
                        new MfaSettingOrigin(MfaSettingSource::GlobalTsConfig, 'auth.mfa.recommendedProvider'),
                    );
                }
            } else {
                $origins = self::withOrigin(
                    $origins,
                    new MfaSettingOrigin(
                        $policy->recommendedMfaProvider->source(),
                        $policy->recommendedMfaProvider->path,
                    ),
                );
            }
        }

        return $affected === [] ? null : new MfaConflictFinding(MfaConflict::RecommendedProviderNotPasskey, array_values($origins), $affected);
    }

    /**
     * The email confirmation sends its code to be_users.email, so a user
     * without an active provider and without a valid address cannot finish the
     * MFA setup. Users with an active provider are not listed: the setup is
     * what the confirmation guards, and they have passed it.
     *
     * @param list<MfaUserFacts> $users
     */
    private function findEmailConfirmationWithoutAddress(MfaSystemPolicy $policy, array $users): ?MfaConflictFinding
    {
        if (!$policy->isMfaSetupEmailConfirmation()) {
            return null;
        }

        $affected = [];

        foreach ($users as $user) {
            if ($user->activeProviders !== [] || $user->hasValidEmail) {
                continue;
            }

            $allowed    = $this->allowedProviders($user, $policy);
            $affected[] = new MfaAffectedUser(
                $user,
                $allowed,
                $this->recommendedProvider($user, $policy, $allowed) ?? '',
                $this->isMfaRequired($user, $policy),
            );
        }

        return $affected === [] ? null : new MfaConflictFinding(MfaConflict::EmailConfirmationWithoutAddress, [], $affected);
    }

    /**
     * The MFA step asks for the first provider of the user
     * (MfaProviderRegistry::getFirstAuthenticationAwareProvider(): the default
     * provider if active, else the first active one). When the core does not
     * offer that provider, MfaController refuses it and the user cannot pass
     * the step, even with another active provider that is offered. The passkey
     * is left to PasskeyNotAllowed.
     *
     * @param list<MfaUserFacts> $users
     */
    private function findFirstProviderNotOffered(MfaSystemPolicy $policy, array $users): ?MfaConflictFinding
    {
        $affected = [];

        foreach ($users as $user) {
            if ($user->firstProvider === MfaConflict::PASSKEY_PROVIDER) {
                continue;
            }

            $allowed   = $this->allowedProviders($user, $policy);
            $candidate = new MfaAffectedUser($user, $allowed, $this->recommendedProvider($user, $policy, $allowed) ?? '');

            if ($candidate->isFirstProviderNotOffered()) {
                $affected[] = $candidate;
            }
        }

        return $affected === [] ? null : new MfaConflictFinding(MfaConflict::ActiveProviderNotOffered, [], $affected);
    }

    /**
     * @param list<MfaUserFacts> $users
     */
    private function findLockedProviders(MfaSystemPolicy $policy, array $users): ?MfaConflictFinding
    {
        $affected = [];

        foreach ($users as $user) {
            $allowed   = $this->allowedProviders($user, $policy);
            $candidate = new MfaAffectedUser($user, $allowed, $this->recommendedProvider($user, $policy, $allowed) ?? '');

            if ($candidate->offeredLockedProviders() !== []) {
                $affected[] = $candidate;
            }
        }

        return $affected === [] ? null : new MfaConflictFinding(MfaConflict::LockedProvider, [], $affected);
    }

    /**
     * @param list<MfaUserFacts> $users
     */
    private function findPasskeyLoginNotCredited(MfaSystemPolicy $policy, array $users): ?MfaConflictFinding
    {
        if ($policy->skipMfaOnPasskeyAuth) {
            return null;
        }

        $affected = $this->passkeyUsersWithMfaRequired($policy, $users);

        if ($affected === []) {
            return null;
        }

        $setting = $policy->extensionSetting(MfaDiagnosisService::EXTENSION_SETTINGS_PATH . 'skipMfaOnPasskeyAuth');
        $origins = $setting instanceof MfaSetting ? [new MfaSettingOrigin($setting->source(), $setting->path)] : [];

        return new MfaConflictFinding(MfaConflict::PasskeyLoginNotCredited, $origins, $affected);
    }

    /**
     * PasskeyAuthenticationService::shouldCreditMfa() credits only a
     * user-verified assertion. The login asks with the configured
     * userVerification, and the WebAuthn library refuses an assertion without
     * user verification only for "required"; with "preferred" or
     * "discouraged" the authenticator decides.
     *
     * @param list<MfaUserFacts> $users
     */
    private function findPasskeyLoginNeedsUserVerification(MfaSystemPolicy $policy, array $users): ?MfaConflictFinding
    {
        $setting = $policy->extensionSetting(MfaDiagnosisService::EXTENSION_SETTINGS_PATH . 'userVerification');

        if (!$policy->skipMfaOnPasskeyAuth || !$setting instanceof MfaSetting || $setting->effectiveValue === self::USER_VERIFICATION_REQUIRED) {
            return null;
        }

        $affected = $this->passkeyUsersWithMfaRequired($policy, $users);

        return $affected === [] ? null : new MfaConflictFinding(
            MfaConflict::PasskeyLoginNeedsUserVerification,
            [new MfaSettingOrigin($setting->source(), $setting->path)],
            $affected,
        );
    }

    /**
     * @param list<MfaUserFacts> $users
     *
     * @return list<MfaAffectedUser>
     */
    private function passkeyUsersWithMfaRequired(MfaSystemPolicy $policy, array $users): array
    {
        $affected = [];

        foreach ($users as $user) {
            if ($user->hasPasskeys && $this->isMfaRequired($user, $policy)) {
                $allowed    = $this->allowedProviders($user, $policy);
                $affected[] = new MfaAffectedUser($user, $allowed, $this->recommendedProvider($user, $policy, $allowed) ?? '');
            }
        }

        return $affected;
    }

    private function findRuntimeOverrides(MfaSystemPolicy $policy): ?MfaConflictFinding
    {
        $origins = [];

        foreach ([$policy->recommendedMfaProvider, ...$policy->extensionSettings] as $setting) {
            if ($setting->overriddenAtRuntime) {
                $origins[] = new MfaSettingOrigin(MfaSettingSource::Runtime, $setting->path);
            }
        }

        return $origins === [] ? null : new MfaConflictFinding(MfaConflict::RuntimeOverride, $origins, []);
    }

    /**
     * @param list<string> $allowedProviders
     */
    private function isValidRecommendation(string $identifier, MfaSystemPolicy $policy, array $allowedProviders): bool
    {
        return $identifier !== '' && in_array($identifier, $allowedProviders, true) && ($policy->providers[$identifier] ?? null)?->defaultProviderAllowed === true;
    }

    /**
     * @param array<int, MfaGroupSettings> $groups
     *
     * @return list<MfaGroupSettings>
     */
    private function groupsOf(MfaUserFacts $user, array $groups): array
    {
        $result = [];

        foreach ($user->groupUids as $uid) {
            if (isset($groups[$uid])) {
                $result[] = $groups[$uid];
            }
        }

        return $result;
    }

    /**
     * Whether the TSconfig field of a group or the user record sets
     * auth.mfa.disableProviders with the passkey outside a condition block; if
     * not, the value comes from a condition block of such a field, TSconfig of
     * an extension, BE.defaultUserTSconfig or an included file.
     *
     * @param array<int, MfaGroupSettings> $groups
     */
    private function recordTsConfigDisablesPasskey(MfaUserFacts $user, array $groups): bool
    {
        foreach ($this->groupsOf($user, $groups) as $group) {
            if ($group->tsConfig->disables(MfaConflict::PASSKEY_PROVIDER)) {
                return true;
            }
        }

        return $user->ownTsConfig->disables(MfaConflict::PASSKEY_PROVIDER);
    }

    /**
     * Whether a group or the user record sets auth.mfa.recommendedProvider
     * outside a condition block.
     *
     * @param array<int, MfaGroupSettings> $groups
     */
    private function recordTsConfigRecommends(MfaUserFacts $user, array $groups, string $recommended): bool
    {
        foreach ($this->groupsOf($user, $groups) as $group) {
            if ($group->tsConfig->recommendedProvider === $recommended) {
                return true;
            }
        }

        return $user->ownTsConfig->recommendedProvider === $recommended;
    }

    /**
     * The origins with the origin added, unless one with its key is there.
     *
     * @param array<string, MfaSettingOrigin> $origins
     *
     * @return array<string, MfaSettingOrigin>
     */
    private static function withOrigin(array $origins, MfaSettingOrigin $origin): array
    {
        $origins[$origin->key()] ??= $origin;

        return $origins;
    }
}
