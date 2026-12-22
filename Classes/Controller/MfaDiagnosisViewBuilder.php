<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Controller;

use Netresearch\NrPasskeysBe\Domain\Dto\MfaAffectedUser;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaConflictFinding;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaDiagnosis;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaGroupSettings;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaSetting;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaSettingOrigin;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaSystemPolicy;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaTsConfig;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaUnreadableUser;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaUserFacts;
use Netresearch\NrPasskeysBe\Domain\Enum\EnforcementLevel;
use Netresearch\NrPasskeysBe\Domain\Enum\MfaConflict;
use Netresearch\NrPasskeysBe\Domain\Enum\MfaFixGoal;
use Netresearch\NrPasskeysBe\Domain\Enum\MfaSettingSource;
use Netresearch\NrPasskeysBe\Service\MfaDiagnosisService;
use Netresearch\NrPasskeysBe\Utility\TranslationTrait;
use TYPO3\CMS\Backend\Routing\UriBuilder;
use TYPO3\CMS\Core\Localization\LanguageService;
use TYPO3\CMS\Core\Type\ContextualFeedbackSeverity;

use function array_filter;
use function array_map;
use function array_values;
use function implode;
use function in_array;
use function sprintf;
use function str_starts_with;

/**
 * Turns an MfaDiagnosis into the plain arrays the MFA view of the admin
 * module renders: translated labels, display values and edit links.
 */
final readonly class MfaDiagnosisViewBuilder
{
    use TranslationTrait;

    private const SETTING_LABELS = [
        MfaDiagnosisService::REQUIRE_MFA_PATH                                      => ['mfaDiagnosis.setting.requireMfa', 'Require MFA'],
        MfaDiagnosisService::RECOMMENDED_MFA_PROVIDER_PATH                         => ['mfaDiagnosis.setting.recommendedMfaProvider', 'Recommended MFA provider'],
        MfaDiagnosisService::EXTENSION_SETTINGS_PATH . 'skipMfaOnPasskeyAuth'      => ['mfaDiagnosis.setting.skipMfaOnPasskeyAuth', 'Skip MFA after passkey login'],
        MfaDiagnosisService::EXTENSION_SETTINGS_PATH . 'disablePasswordLogin'      => ['mfaDiagnosis.setting.disablePasswordLogin', 'Disable password login'],
        MfaDiagnosisService::EXTENSION_SETTINGS_PATH . 'userVerification'          => ['mfaDiagnosis.setting.userVerification', 'User verification'],
        MfaDiagnosisService::EXTENSION_SETTINGS_PATH . 'mfaSetupEmailConfirmation' => ['mfaDiagnosis.setting.mfaSetupEmailConfirmation', 'Confirm MFA setup by email'],
    ];

    private const BOOLEAN_SETTINGS = [
        MfaDiagnosisService::EXTENSION_SETTINGS_PATH . 'skipMfaOnPasskeyAuth',
        MfaDiagnosisService::EXTENSION_SETTINGS_PATH . 'disablePasswordLogin',
        MfaDiagnosisService::EXTENSION_SETTINGS_PATH . 'mfaSetupEmailConfirmation',
    ];

    private const USER_VERIFICATION_REQUIRED = 'required';

    public function __construct(private UriBuilder $uriBuilder) {}

    /**
     * @return array<string, mixed>
     */
    public function build(MfaDiagnosis $diagnosis): array
    {
        $policy    = $diagnosis->policy;
        $groups    = [];
        $returnUrl = (string) $this->uriBuilder->buildUriFromRoute('admin_passkeys.mfa');

        foreach ($diagnosis->groups as $group) {
            $groups[$group->uid] = $group;
        }

        return [
            'conflicts' => array_map(
                fn (MfaConflictFinding $finding): array => $this->conflictRow($finding, $policy, $groups, $returnUrl),
                $diagnosis->conflicts,
            ),
            'systemSettings' => [
                $this->settingRow($policy->requireMfa, $policy),
                $this->settingRow($policy->recommendedMfaProvider, $policy),
            ],
            'extensionSettings' => array_map(
                fn (MfaSetting $setting): array => $this->settingRow($setting, $policy),
                $policy->extensionSettings,
            ),
            'groups' => array_map(
                fn (MfaGroupSettings $group): array => $this->groupRow($group, $policy, $returnUrl),
                $diagnosis->groups,
            ),
            'unreadableUsers' => array_map(
                fn (MfaUnreadableUser $user): array => [
                    'uid'      => $user->uid,
                    'username' => $user->username,
                    'editUrl'  => $this->editUrl('be_users', $user->uid, $returnUrl),
                ],
                $diagnosis->unreadableUsers,
            ),
            'unknownEnforcementUsers' => array_map(
                fn (MfaUserFacts $user): array => $this->userRow($user, $policy, $groups, $returnUrl, [], ''),
                array_values(
                    array_filter(
                        $diagnosis->users,
                        static fn (MfaUserFacts $user): bool => !$user->enforcement instanceof EnforcementLevel,
                    ),
                ),
            ),
            'evaluatedUsers'            => $diagnosis->evaluatedUsers,
            'passkeyProviderRegistered' => isset($policy->providers[MfaConflict::PASSKEY_PROVIDER]),
            'mfaFixUrl'                 => (string) $this->uriBuilder->buildUriFromRoute('admin_passkeys.mfaFix'),
        ];
    }

    /**
     * @param array<int, MfaGroupSettings> $groups
     *
     * @return array<string, mixed>
     */
    private function conflictRow(
        MfaConflictFinding $finding,
        MfaSystemPolicy $policy,
        array $groups,
        string $returnUrl,
    ): array {
        $users    = [];
        $blocking = false;

        foreach ($finding->users as $affected) {
            $blocking = $blocking || $finding->conflict === MfaConflict::PasskeyNotAllowed && $affected->isPasskeyChallengedButNotAllowed() || $finding->conflict === MfaConflict::EmailConfirmationWithoutAddress && $affected->mfaRequired;
            $users[]  = $this->userRow(
                $affected->user,
                $policy,
                $groups,
                $returnUrl,
                $affected->allowedProviders,
                $this->note($finding->conflict, $affected, $policy),
            );
        }

        $severity = match ($finding->conflict) {
            MfaConflict::PasskeyNotAllowed, MfaConflict::EmailConfirmationWithoutAddress                                                     => $blocking ? ContextualFeedbackSeverity::ERROR : ContextualFeedbackSeverity::WARNING,
            MfaConflict::ActiveProviderNotOffered                                                                                            => ContextualFeedbackSeverity::ERROR,
            MfaConflict::LockedProvider, MfaConflict::RuntimeOverride                                                                        => ContextualFeedbackSeverity::WARNING,
            MfaConflict::RecommendedProviderNotPasskey, MfaConflict::PasskeyLoginNotCredited, MfaConflict::PasskeyLoginNeedsUserVerification => ContextualFeedbackSeverity::INFO,
        };

        return [
            'identifier' => $finding->conflict->value,
            'title'      => $this->translate($finding->conflict->titleLabelKey(), $finding->conflict->value),
            'effect'     => $this->translate($finding->conflict->effectLabelKey(), ''),
            'state'      => $severity->value,
            'origins'    => array_map(fn (MfaSettingOrigin $origin): array => $this->originRow($origin, $returnUrl), $finding->origins),
            'users'      => $users,
            'fixUrl'     => $this->fixUrl($finding->conflict),
        ];
    }

    /**
     * The preview of the MFA fix with the goal that resolves the conflict;
     * empty for conflicts the fix does not resolve (a locked provider needs
     * the user's own action, a runtime override a change of additional.php,
     * a provider the core does not offer an allowed provider or a deactivation,
     * the user verification of passkey logins a decision of the administrator,
     * a missing email address an entry in the user record).
     */
    private function fixUrl(MfaConflict $conflict): string
    {
        return match ($conflict) {
            MfaConflict::PasskeyNotAllowed, MfaConflict::RecommendedProviderNotPasskey, MfaConflict::PasskeyLoginNotCredited                                                                               => (string) $this->uriBuilder->buildUriFromRoute('admin_passkeys.mfaFix', ['goal' => MfaFixGoal::SecondFactor->value]),
            MfaConflict::LockedProvider, MfaConflict::RuntimeOverride, MfaConflict::PasskeyLoginNeedsUserVerification, MfaConflict::EmailConfirmationWithoutAddress, MfaConflict::ActiveProviderNotOffered => '',
        };
    }

    private function note(MfaConflict $conflict, MfaAffectedUser $affected, MfaSystemPolicy $policy): string
    {
        return match ($conflict) {
            MfaConflict::PasskeyNotAllowed             => $this->passkeyNotAllowedNote($affected, $policy),
            MfaConflict::RecommendedProviderNotPasskey => sprintf(
                $this->translate('mfaDiagnosis.note.recommended', 'Recommended: %s'),
                $this->providerTitle($affected->recommendedProvider, $policy),
            ),
            MfaConflict::LockedProvider => sprintf(
                $this->translate('mfaDiagnosis.note.locked', 'Locked: %s'),
                $this->providerTitles($affected->offeredLockedProviders(), $policy),
            ),
            MfaConflict::ActiveProviderNotOffered                                                                                                                            => $this->notOfferedNote($affected, $policy),
            MfaConflict::PasskeyLoginNotCredited, MfaConflict::PasskeyLoginNeedsUserVerification, MfaConflict::RuntimeOverride, MfaConflict::EmailConfirmationWithoutAddress => '',
        };
    }

    /**
     * The provider the MFA step asks for first, with the reason the core does
     * not offer it, and the other active providers that are not offered.
     */
    private function notOfferedNote(MfaAffectedUser $affected, MfaSystemPolicy $policy): string
    {
        $first  = $affected->user->firstProvider;
        $others = [];

        foreach ($affected->unofferedActiveProviders() as $identifier) {
            if ($identifier !== $first) {
                $others[] = $this->notOfferedEntry($affected, $identifier, $policy);
            }
        }

        $note = sprintf(
            $this->translate('mfaDiagnosis.note.notOffered', 'Asked first, not offered: %s'),
            $this->notOfferedEntry($affected, $first, $policy),
        );

        if ($others !== []) {
            $note .= ' ' . sprintf(
                $this->translate('mfaDiagnosis.note.notOffered.others', 'Also not offered: %s'),
                implode(', ', $others),
            );
        }

        return $note;
    }

    private function notOfferedEntry(MfaAffectedUser $affected, string $identifier, MfaSystemPolicy $policy): string
    {
        $reasons = [];

        if ($affected->isMissingFromGroups($identifier)) {
            $reasons[] = $this->translate('mfaDiagnosis.note.notOffered.groups', "not in the MFA providers of the user's groups");
        }

        if ($affected->isDisabledByTsConfig($identifier)) {
            $reasons[] = $this->translate('mfaDiagnosis.note.notOffered.tsConfig', 'disabled in auth.mfa.disableProviders');
        }

        return $this->providerTitle($identifier, $policy) . ' (' . implode('; ', $reasons) . ')';
    }

    /**
     * The MFA step asks first for the passkey the user may not use, so it
     * cannot be completed. A passkey login that PasskeyLoginCompletion credits
     * as second factor skips the step: skipMfaOnPasskeyAuth on, a passkey of
     * the user, an active provider the core allows the user and no locked one,
     * and a user-verified assertion
     * (PasskeyAuthenticationService::shouldCreditMfa()). Only userVerification
     * "required" guarantees that: the login asks with the configured value,
     * and the WebAuthn library refuses an assertion without user verification
     * only for "required". With "preferred" or "discouraged" the view does
     * not count on the credit.
     */
    private function passkeyNotAllowedNote(MfaAffectedUser $affected, MfaSystemPolicy $policy): string
    {
        if (!$affected->isPasskeyChallengedButNotAllowed()) {
            return '';
        }

        if ($policy->skipMfaOnPasskeyAuth && self::requiresUserVerification($policy) && $affected->user->hasPasskeys && $affected->hasOfferedActiveProvider() && $affected->offeredLockedProviders() === []) {
            return $this->translate(
                'mfaDiagnosis.note.passkeyChallengedPasskeyLoginOnly',
                'The MFA step asks first for the passkey, which this user may not use: the user can sign in only with a passkey login that counts as second factor.',
            );
        }

        return $this->translate(
            'mfaDiagnosis.note.passkeyChallenged',
            'The MFA step asks first for the passkey, which this user may not use: this user cannot sign in.',
        );
    }

    private static function requiresUserVerification(MfaSystemPolicy $policy): bool
    {
        return $policy->extensionSetting(MfaDiagnosisService::EXTENSION_SETTINGS_PATH . 'userVerification')?->effectiveValue === self::USER_VERIFICATION_REQUIRED;
    }

    /**
     * @param array<int, MfaGroupSettings> $groups
     * @param list<string>                 $allowedProviders
     *
     * @return array<string, mixed>
     */
    private function userRow(
        MfaUserFacts $user,
        MfaSystemPolicy $policy,
        array $groups,
        string $returnUrl,
        array $allowedProviders,
        string $note,
    ): array {
        $titles = [];

        foreach ($user->groupUids as $uid) {
            if (isset($groups[$uid])) {
                $titles[] = $groups[$uid]->title;
            }
        }

        return [
            'uid'      => $user->uid,
            'username' => $user->username,
            'isAdmin'  => $user->isAdmin,
            'editUrl'  => $this->editUrl('be_users', $user->uid, $returnUrl),
            'groups'   => implode(', ', $titles),
            'allowed'  => $this->providerTitles($allowedProviders, $policy),
            'active'   => $this->providerTitles($user->activeProviders, $policy),
            'note'     => $note,
            // Files the user record includes (TYPO3 v14): not parsed, named so an
            // administrator can look for a value set there.
            'tsConfigIncludes' => implode(', ', $user->tsConfigIncludeList()),
        ];
    }

    /**
     * @return array<string, mixed>
     */
    private function originRow(MfaSettingOrigin $origin, string $returnUrl): array
    {
        $url = match ($origin->source) {
            MfaSettingSource::GroupRecord, MfaSettingSource::GroupTsConfig => $this->editUrl('be_groups', $origin->recordUid, $returnUrl),
            MfaSettingSource::UserTsConfig                                 => $this->editUrl('be_users', $origin->recordUid, $returnUrl),
            default                                                        => '',
        };

        return [
            'source'      => $this->sourceLabel($origin->source),
            'detail'      => $origin->detail,
            'recordTitle' => $origin->recordTitle,
            'url'         => $origin->recordUid > 0 ? $url : '',
            'conditional' => $origin->conditional,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    private function settingRow(MfaSetting $setting, MfaSystemPolicy $policy): array
    {
        [$key, $fallback] = self::SETTING_LABELS[$setting->path] ?? ['', $setting->path];

        return [
            'label'      => $key === '' ? $fallback : $this->translate($key, $fallback),
            'path'       => $setting->path,
            'effective'  => $this->displayValue($setting, $setting->effectiveValue, $policy),
            'stored'     => $setting->storedValue === null ? '' : $this->displayValue($setting, $setting->storedValue, $policy),
            'isStored'   => $setting->storedValue !== null,
            'source'     => $this->sourceLabel($setting->source()),
            'overridden' => $setting->overriddenAtRuntime,
        ];
    }

    private function displayValue(MfaSetting $setting, string $value, MfaSystemPolicy $policy): string
    {
        return match (true) {
            $setting->path === MfaDiagnosisService::REQUIRE_MFA_PATH              => sprintf('%s: %s', $value, $this->translate('mfaDiagnosis.requireMfa.' . $value, $value)),
            $setting->path === MfaDiagnosisService::RECOMMENDED_MFA_PROVIDER_PATH => $value === '' ? $this->translate('mfaDiagnosis.value.none', 'none') : $this->providerTitle($value, $policy),
            in_array($setting->path, self::BOOLEAN_SETTINGS, true)                => $value === '1' ? $this->translate('mfaDiagnosis.value.on', 'on') : $this->translate('mfaDiagnosis.value.off', 'off'),
            default                                                               => $value,
        };
    }

    /**
     * @return array<string, mixed>
     */
    private function groupRow(MfaGroupSettings $group, MfaSystemPolicy $policy, string $returnUrl): array
    {
        $level = EnforcementLevel::tryFrom($group->enforcement);

        return [
            'uid'                 => $group->uid,
            'title'               => $group->title,
            'hidden'              => $group->hidden,
            'editUrl'             => $this->editUrl('be_groups', $group->uid, $returnUrl),
            'mfaProviders'        => $this->providerTitles($group->mfaProviderList(), $policy),
            'tsRequired'          => self::tsValue($group->tsConfig, 'required'),
            'tsDisableProviders'  => self::tsValue($group->tsConfig, 'disableProviders'),
            'tsRecommended'       => self::tsValue($group->tsConfig, 'recommendedProvider'),
            'tsConfigIncludes'    => implode(', ', $group->tsConfigIncludeList()),
            'enforcement'         => $level instanceof EnforcementLevel ? $this->translate('enforcement.level.' . $level->value, $level->name) : $group->enforcement,
            'gracePeriodDays'     => $group->gracePeriodDays,
            'enforcementIsActive' => $level instanceof EnforcementLevel && $level !== EnforcementLevel::Off,
            'enforcementInvalid'  => !$level instanceof EnforcementLevel,
        ];
    }

    /**
     * The value of a TSconfig option outside condition blocks, and whether a
     * condition block of the field sets or changes it.
     *
     * @param 'required'|'disableProviders'|'recommendedProvider' $option
     *
     * @return array{set: bool, value: string, conditional: bool}
     */
    private static function tsValue(MfaTsConfig $tsConfig, string $option): array
    {
        $value = match ($option) {
            'required'            => $tsConfig->required,
            'disableProviders'    => $tsConfig->disableProviders,
            'recommendedProvider' => $tsConfig->recommendedProvider,
        };

        return ['set' => $value !== null, 'value' => $value ?? '', 'conditional' => $tsConfig->isConditional($option)];
    }

    /**
     * @param list<string> $identifiers
     */
    private function providerTitles(array $identifiers, MfaSystemPolicy $policy): string
    {
        return implode(
            ', ',
            array_map(fn (string $identifier): string => $this->providerTitle($identifier, $policy), $identifiers),
        );
    }

    private function providerTitle(string $identifier, MfaSystemPolicy $policy): string
    {
        $title = $policy->providers[$identifier]->title ?? '';

        if ($title === '') {
            return $identifier;
        }

        if (str_starts_with($title, 'LLL:')) {
            $lang       = $GLOBALS['LANG'] ?? null;
            $translated = $lang instanceof LanguageService ? $lang->sL($title) : '';
            $title      = $translated !== '' ? $translated : $identifier;
        }

        return $title;
    }

    private function sourceLabel(MfaSettingSource $source): string
    {
        $fallback = match ($source) {
            MfaSettingSource::Default                => 'Default',
            MfaSettingSource::SettingsFile           => 'config/system/settings.php',
            MfaSettingSource::Runtime                => 'Overridden at runtime',
            MfaSettingSource::GroupRecord            => 'Group record',
            MfaSettingSource::GroupTsConfig          => 'TSconfig of group',
            MfaSettingSource::UserTsConfig           => 'TSconfig of user',
            MfaSettingSource::GlobalTsConfig         => 'Not set in the TSconfig field of a group or user record. Possible sources: user TSconfig of an extension, BE.defaultUserTSconfig (TYPO3 v12 and v13), a TSconfig file included by the user or a group record (TYPO3 v14)',
            MfaSettingSource::ExtensionConfiguration => 'Extension configuration',
        };

        return $this->translate($source->labelKey(), $fallback);
    }

    private function editUrl(string $table, int $uid, string $returnUrl): string
    {
        return (string) $this->uriBuilder->buildUriFromRoute(
            'record_edit',
            ['edit[' . $table . '][' . $uid . ']' => 'edit', 'returnUrl' => $returnUrl],
        );
    }
}
