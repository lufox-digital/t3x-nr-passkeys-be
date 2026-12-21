<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Service;

use Netresearch\NrPasskeysBe\Domain\Dto\MfaConflictFinding;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaDiagnosis;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaFixChange;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaFixContext;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaFixPlan;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaFixRequest;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaFixUncoveredUser;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaGroupSettings;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaSetting;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaSettingOrigin;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaTsConfig;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaUserFacts;
use Netresearch\NrPasskeysBe\Domain\Enum\EnforcementLevel;
use Netresearch\NrPasskeysBe\Domain\Enum\MfaConflict;
use Netresearch\NrPasskeysBe\Domain\Enum\MfaFixDisposition;
use Netresearch\NrPasskeysBe\Domain\Enum\MfaFixGoal;
use Netresearch\NrPasskeysBe\Domain\Enum\MfaFixReason;
use Netresearch\NrPasskeysBe\Domain\Enum\MfaFixTarget;
use Netresearch\NrPasskeysBe\Domain\Enum\MfaSettingSource;
use TYPO3\CMS\Core\Utility\GeneralUtility;

use function array_intersect;
use function array_key_exists;
use function array_unique;
use function explode;
use function implode;
use function in_array;
use function sprintf;
use function var_export;

/**
 * Computes the changes of the MFA fix from the MFA diagnosis, the goal the
 * administrator chose and what the signed-in user may change. Reads nothing
 * and writes nothing: the same input gives the same plan.
 *
 * Goal "second factor":
 * - BE/recommendedMfaProvider becomes "passkey" (settings.php).
 * - skipMfaOnPasskeyAuth becomes on (extension configuration), so that a
 *   passkey login counts as MFA.
 * - "passkey" is added to mfa_providers of every group that lists providers
 *   and lacks it (group records). A group with an empty list is left alone:
 *   the core allows a user the union of the lists of the user's groups
 *   (BackendUserAuthentication::check('mfa_providers')), so an empty list
 *   grants nothing, and adding the passkey would allow it to members who have
 *   no list at all.
 * - TSconfig that disables the passkey or recommends another provider is
 *   shown as a snippet; the module does not edit TSconfig.
 *
 * Goal "enforcement": passkey_enforcement and, for the level "required",
 * passkey_grace_period_days of one group.
 *
 * settings.php and the extension configuration are written only for system
 * maintainers, and only when the value is not overridden at runtime and
 * settings.php is writable; otherwise the change carries the line for
 * additional.php. A later file that sets the same value as settings.php is
 * not visible here; the result page reports it after the write. Group records
 * are written for administrators.
 */
final readonly class MfaFixPlanner
{
    public const GRACE_DAYS_MIN = 1;

    public const GRACE_DAYS_MAX = 365;

    public const SKIP_MFA_PATH = MfaDiagnosisService::EXTENSION_SETTINGS_PATH . 'skipMfaOnPasskeyAuth';

    public function plan(MfaDiagnosis $diagnosis, MfaFixRequest $request, MfaFixContext $context): MfaFixPlan
    {
        return match ($request->goal) {
            MfaFixGoal::SecondFactor => $this->planSecondFactor($diagnosis, $context),
            MfaFixGoal::Enforcement  => $this->planEnforcement($diagnosis, $request, $context),
        };
    }

    private function planSecondFactor(MfaDiagnosis $diagnosis, MfaFixContext $context): MfaFixPlan
    {
        // The goal takes no form values; a plan for it does not depend on them.
        $request = new MfaFixRequest(MfaFixGoal::SecondFactor);

        if (!array_key_exists(MfaConflict::PASSKEY_PROVIDER, $diagnosis->policy->providers)) {
            return new MfaFixPlan($request, [], ['mfaFix.error.providerNotRegistered']);
        }

        $changes     = [];
        $recommended = $diagnosis->policy->recommendedMfaProvider;

        if ($recommended->effectiveValue !== MfaConflict::PASSKEY_PROVIDER) {
            $changes[] = $this->settingChange(MfaFixTarget::SystemSetting, $recommended, MfaConflict::PASSKEY_PROVIDER, $context);
        }

        $skipMfa = $diagnosis->policy->extensionSetting(self::SKIP_MFA_PATH);

        if ($skipMfa instanceof MfaSetting && $skipMfa->effectiveValue !== '1') {
            $changes[] = $this->settingChange(MfaFixTarget::ExtensionSetting, $skipMfa, '1', $context);
        }

        $writtenGroups = [];

        foreach ($diagnosis->groups as $group) {
            $change = $this->groupProviderChange($group, $context);

            if ($change instanceof MfaFixChange) {
                $changes[] = $change;

                if ($change->disposition === MfaFixDisposition::Write) {
                    $writtenGroups[] = $group->uid;
                }
            }
        }

        foreach ($diagnosis->conflicts as $finding) {
            foreach ($this->tsConfigChanges($finding, $diagnosis) as $change) {
                $changes[] = $change;
            }
        }

        return new MfaFixPlan($request, $changes, [], $this->uncoveredUsers($diagnosis, $writtenGroups));
    }

    private function planEnforcement(
        MfaDiagnosis $diagnosis,
        MfaFixRequest $request,
        MfaFixContext $context,
    ): MfaFixPlan {
        $group         = $this->findGroup($diagnosis, $request->groupUid);
        $level         = EnforcementLevel::tryFrom($request->level);
        $usesGraceDays = $level === EnforcementLevel::Required;
        $errors        = $this->enforcementErrors(
            $group instanceof MfaGroupSettings,
            $level instanceof EnforcementLevel,
            $usesGraceDays && ($request->graceDays < self::GRACE_DAYS_MIN || $request->graceDays > self::GRACE_DAYS_MAX),
        );

        // The grace period applies only to the level "required"; for other levels it is neither validated nor written.
        $request = new MfaFixRequest(
            MfaFixGoal::Enforcement,
            $request->groupUid,
            $request->level,
            $usesGraceDays ? $request->graceDays : 0,
        );

        if ($errors !== [] || !$group instanceof MfaGroupSettings || !$level instanceof EnforcementLevel) {
            return new MfaFixPlan($request, [], $errors);
        }

        $disposition = $context->isAdmin ? MfaFixDisposition::Write : MfaFixDisposition::Denied;
        $reason      = $context->isAdmin ? MfaFixReason::None : MfaFixReason::NeedsAdministrator;
        $changes     = [];

        if ($group->enforcement !== $level->value) {
            $changes[] = $this->groupChange($group, 'passkey_enforcement', $group->enforcement, $level->value, $disposition, $reason);
        }

        if ($usesGraceDays && $group->gracePeriodDays !== $request->graceDays) {
            $changes[] = $this->groupChange(
                $group,
                'passkey_grace_period_days',
                (string) $group->gracePeriodDays,
                (string) $request->graceDays,
                $disposition,
                $reason,
            );
        }

        return new MfaFixPlan($request, $changes);
    }

    private function findGroup(MfaDiagnosis $diagnosis, int $uid): ?MfaGroupSettings
    {
        foreach ($diagnosis->groups as $candidate) {
            if ($candidate->uid === $uid) {
                return $candidate;
            }
        }

        return null;
    }

    /**
     * @return list<string>
     */
    private function enforcementErrors(bool $groupFound, bool $levelValid, bool $graceDaysInvalid): array
    {
        $errors = [];

        if (!$groupFound) {
            $errors[] = 'mfaFix.error.groupNotFound';
        }

        if (!$levelValid) {
            $errors[] = 'mfaFix.error.invalidLevel';
        }

        if ($graceDaysInvalid) {
            $errors[] = 'mfaFix.error.invalidGraceDays';
        }

        return $errors;
    }

    private function settingChange(
        MfaFixTarget $target,
        MfaSetting $setting,
        string $newValue,
        MfaFixContext $context,
    ): MfaFixChange {
        [$disposition, $reason] = match (true) {
            !$context->isSystemMaintainer => [MfaFixDisposition::Denied, MfaFixReason::NeedsSystemMaintainer],
            $setting->overriddenAtRuntime => [MfaFixDisposition::Snippet, MfaFixReason::RuntimeOverride],
            !$context->settingsWritable   => [MfaFixDisposition::Snippet, MfaFixReason::SettingsNotWritable],
            default                       => [MfaFixDisposition::Write, MfaFixReason::None],
        };

        return new MfaFixChange(
            target: $target,
            path: $setting->path,
            oldValue: $setting->effectiveValue,
            newValue: $newValue,
            disposition: $disposition,
            reason: $reason,
            snippet: $disposition === MfaFixDisposition::Snippet ? self::additionalConfigurationLine($setting->path, $newValue) : '',
        );
    }

    private function groupProviderChange(MfaGroupSettings $group, MfaFixContext $context): ?MfaFixChange
    {
        $providers = $group->mfaProviderList();

        if (in_array(MfaConflict::PASSKEY_PROVIDER, $providers, true)) {
            return null;
        }

        if ($providers === []) {
            return $this->groupChange(
                $group,
                'mfa_providers',
                '',
                '',
                MfaFixDisposition::Skipped,
                MfaFixReason::EmptyProviderList,
            );
        }

        // The DataHandler stores the list trimmed and without duplicates; the read-back compares with that form.
        $newValue = implode(',', array_unique([...$providers, MfaConflict::PASSKEY_PROVIDER]));

        return $context->isAdmin ? $this->groupChange(
            $group,
            'mfa_providers',
            $group->mfaProviders,
            $newValue,
            MfaFixDisposition::Write,
            MfaFixReason::None,
        ) : $this->groupChange(
            $group,
            'mfa_providers',
            $group->mfaProviders,
            $newValue,
            MfaFixDisposition::Denied,
            MfaFixReason::NeedsAdministrator,
        );
    }

    private function groupChange(
        MfaGroupSettings $group,
        string $field,
        string $oldValue,
        string $newValue,
        MfaFixDisposition $disposition,
        MfaFixReason $reason,
    ): MfaFixChange {
        return new MfaFixChange(
            target: MfaFixTarget::GroupRecord,
            path: $field,
            oldValue: $oldValue,
            newValue: $newValue,
            disposition: $disposition,
            reason: $reason,
            recordUid: $group->uid,
            recordTitle: $group->title,
            recordTable: 'be_groups',
            recordHidden: $group->hidden,
        );
    }

    /**
     * TSconfig changes for the TSconfig origins of the two conflicts the goal
     * resolves: auth.mfa.disableProviders that names the passkey, and
     * auth.mfa.recommendedProvider set to another provider.
     *
     * @return list<MfaFixChange>
     */
    private function tsConfigChanges(MfaConflictFinding $finding, MfaDiagnosis $diagnosis): array
    {
        $option = match ($finding->conflict) {
            MfaConflict::PasskeyNotAllowed             => 'disableProviders',
            MfaConflict::RecommendedProviderNotPasskey => 'recommendedProvider',
            default                                    => '',
        };

        if ($option === '') {
            return [];
        }

        $changes = [];

        foreach ($finding->origins as $origin) {
            if ($origin->detail !== 'auth.mfa.' . $option || !in_array(
                $origin->source,
                [MfaSettingSource::GroupTsConfig, MfaSettingSource::UserTsConfig, MfaSettingSource::GlobalTsConfig],
                true,
            )) {
                continue;
            }

            $oldValue             = $this->tsConfigValue($origin, $option, $finding, $diagnosis);
            [$newValue, $snippet] = $option === 'disableProviders' ? [
                self::withoutPasskey($oldValue),
                'auth.mfa.disableProviders := removeFromList(' . MfaConflict::PASSKEY_PROVIDER . ')',
            ] : [MfaConflict::PASSKEY_PROVIDER, 'auth.mfa.recommendedProvider = ' . MfaConflict::PASSKEY_PROVIDER];

            $changes[] = new MfaFixChange(
                target: MfaFixTarget::TsConfig,
                path: $origin->detail,
                oldValue: $oldValue,
                newValue: $newValue,
                disposition: MfaFixDisposition::Snippet,
                reason: MfaFixReason::TsConfigNotEdited,
                recordUid: $origin->recordUid,
                recordTitle: $origin->recordTitle,
                recordTable: match ($origin->source) {
                    MfaSettingSource::GroupTsConfig => 'be_groups',
                    MfaSettingSource::UserTsConfig  => 'be_users',
                    default                         => '',
                },
                snippet: $snippet,
            );
        }

        return $changes;
    }

    /**
     * The value of the TSconfig option where the origin names it. Outside a
     * record (TSconfig of an extension, BE.defaultUserTSconfig, an included
     * file) the value in effect for the first affected user stands for it.
     */
    private function tsConfigValue(
        MfaSettingOrigin $origin,
        string $option,
        MfaConflictFinding $finding,
        MfaDiagnosis $diagnosis,
    ): string {
        return match ($origin->source) {
            MfaSettingSource::GroupTsConfig                                  => $this->groupTsConfigValue($origin, $option, $diagnosis),
            MfaSettingSource::UserTsConfig, MfaSettingSource::GlobalTsConfig => $this->affectedUserTsConfigValue($origin, $option, $finding),
            default                                                          => '',
        };
    }

    private function groupTsConfigValue(MfaSettingOrigin $origin, string $option, MfaDiagnosis $diagnosis): string
    {
        $group = $this->findGroup($diagnosis, $origin->recordUid);

        return $group instanceof MfaGroupSettings ? self::option($group->tsConfig, $option) : '';
    }

    private function affectedUserTsConfigValue(
        MfaSettingOrigin $origin,
        string $option,
        MfaConflictFinding $finding,
    ): string {
        foreach ($finding->users as $affected) {
            $user = $affected->user;

            if ($origin->source === MfaSettingSource::UserTsConfig && $user->uid === $origin->recordUid) {
                return self::option($user->ownTsConfig, $option);
            }

            if ($origin->source === MfaSettingSource::GlobalTsConfig) {
                return self::option($user->mergedTsConfig, $option);
            }
        }

        return '';
    }

    /**
     * Users of the conflict "passkey not allowed" for whom the passkey stays
     * not allowed after the planned writes.
     *
     * @param list<int> $writtenGroups Groups whose mfa_providers gets the passkey
     *
     * @return list<MfaFixUncoveredUser>
     */
    private function uncoveredUsers(MfaDiagnosis $diagnosis, array $writtenGroups): array
    {
        $uncovered = [];

        foreach ($diagnosis->conflicts as $finding) {
            if ($finding->conflict !== MfaConflict::PasskeyNotAllowed) {
                continue;
            }

            foreach ($finding->users as $affected) {
                $reason = $this->uncoveredReason($affected->user, $writtenGroups);

                if ($reason !== MfaFixReason::None) {
                    $uncovered[] = new MfaFixUncoveredUser($affected->user->uid, $affected->user->username, $reason);
                }
            }
        }

        return $uncovered;
    }

    /**
     * @param list<int> $writtenGroups
     */
    private function uncoveredReason(MfaUserFacts $user, array $writtenGroups): MfaFixReason
    {
        if ($user->mergedTsConfig->disables(MfaConflict::PASSKEY_PROVIDER)) {
            return MfaFixReason::TsConfigNotEdited;
        }

        $covered = $user->isAdmin || GeneralUtility::inList($user->groupMfaProviders, MfaConflict::PASSKEY_PROVIDER) || array_intersect($user->groupUids, $writtenGroups) !== [];

        return $covered ? MfaFixReason::None : MfaFixReason::EmptyProviderList;
    }

    private static function option(MfaTsConfig $tsConfig, string $option): string
    {
        return ($option === 'disableProviders' ? $tsConfig->disableProviders : $tsConfig->recommendedProvider) ?? '';
    }

    private static function withoutPasskey(string $list): string
    {
        $kept = [];

        foreach (explode(',', $list) as $item) {
            if ($item !== MfaConflict::PASSKEY_PROVIDER && $item !== '') {
                $kept[] = $item;
            }
        }

        return implode(',', $kept);
    }

    /**
     * The line for config/system/additional.php that sets the value, for a
     * path like BE/recommendedMfaProvider or EXTENSIONS/nr_passkeys_be/key.
     */
    public static function additionalConfigurationLine(string $path, string $value): string
    {
        $keys = '';

        foreach (explode('/', $path) as $segment) {
            $keys .= '[' . var_export($segment, true) . ']';
        }

        return sprintf("\$GLOBALS['TYPO3_CONF_VARS']%s = %s;", $keys, var_export($value, true));
    }
}
