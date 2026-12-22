<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Service;

use Netresearch\NrPasskeysBe\Domain\Dto\MfaGroupSettings;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaSettingOrigin;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaSystemPolicy;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaTsConfig;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaUserFacts;
use Netresearch\NrPasskeysBe\Domain\Enum\EnforcementLevel;
use Netresearch\NrPasskeysBe\Domain\Enum\MfaConflict;
use Netresearch\NrPasskeysBe\Domain\Enum\MfaSettingSource;
use TYPO3\CMS\Core\Utility\GeneralUtility;

/**
 * Names where the setting behind an MFA conflict of one user comes from: the
 * groups and the user record that set it, and the global sources when no
 * record sets it outside a condition block.
 *
 * Holds no state and reads nothing: MfaConflictDetector decides which users a
 * conflict applies to and merges the origins of all of them. The origins of one
 * user are in the order group TSconfig, user TSconfig, global TSconfig, then
 * group records.
 */
final readonly class MfaSettingOriginResolver
{
    /**
     * @param array<int, MfaGroupSettings> $groups Keyed by uid
     *
     * @return list<MfaSettingOrigin>
     */
    public function forPasskeyNotAllowed(MfaUserFacts $user, array $groups): array
    {
        $origins = [];

        if ($user->mergedTsConfig->disables(MfaConflict::PASSKEY_PROVIDER)) {
            $origins = $this->tsConfigOrigins(
                $user,
                $groups,
                'disableProviders',
                'auth.mfa.disableProviders',
                static fn (MfaTsConfig $tsConfig): bool => $tsConfig->disables(MfaConflict::PASSKEY_PROVIDER),
            );
        }

        if (!$user->isAdmin && !GeneralUtility::inList($user->groupMfaProviders, MfaConflict::PASSKEY_PROVIDER)) {
            foreach ($this->groupsOf($user, $groups) as $group) {
                $origins[] = new MfaSettingOrigin(MfaSettingSource::GroupRecord, 'mfa_providers', $group->uid, $group->title);
            }
        }

        return $origins;
    }

    /**
     * @param array<int, MfaGroupSettings> $groups Keyed by uid
     *
     * @return list<MfaSettingOrigin>
     */
    public function forRecommendedProviderNotPasskey(
        MfaUserFacts $user,
        MfaSystemPolicy $policy,
        array $groups,
        string $recommended,
    ): array {
        $origins = $this->enforcementOrigins($user, $groups);

        if ($recommended === ($user->mergedTsConfig->recommendedProvider ?? '')) {
            return [
                ...$origins,
                ...$this->tsConfigOrigins(
                    $user,
                    $groups,
                    'recommendedProvider',
                    'auth.mfa.recommendedProvider',
                    static fn (MfaTsConfig $tsConfig): bool => $tsConfig->recommendedProvider === $recommended,
                ),
            ];
        }

        return [
            ...$origins,
            new MfaSettingOrigin($policy->recommendedMfaProvider->source(), $policy->recommendedMfaProvider->path),
        ];
    }

    /**
     * Only the groups that decide the level, as MfaDiagnosisService resolves it.
     *
     * @param array<int, MfaGroupSettings> $groups
     *
     * @return list<MfaSettingOrigin>
     */
    private function enforcementOrigins(MfaUserFacts $user, array $groups): array
    {
        $origins = [];

        foreach ($user->enforcementGroupUids as $uid) {
            $group = $groups[$uid] ?? null;

            if (!$group instanceof MfaGroupSettings) {
                continue;
            }

            $level = EnforcementLevel::tryFrom($group->enforcement);

            if ($level instanceof EnforcementLevel && $level->severity() >= EnforcementLevel::Required->severity()) {
                $origins[] = new MfaSettingOrigin(MfaSettingSource::GroupRecord, 'passkey_enforcement', $group->uid, $group->title);
            }
        }

        return $origins;
    }

    /**
     * The TSconfig fields of the user's groups and of the user record that set
     * the option, marked conditional where only a condition block sets it. When
     * no field sets it outside a condition block, the value comes from a
     * condition block of such a field, TSconfig of an extension,
     * BE.defaultUserTSconfig or an included file: the global origin is added.
     *
     * @param array<int, MfaGroupSettings> $groups
     * @param callable(MfaTsConfig): bool  $isSet  Whether the field sets the value outside a condition block
     *
     * @return list<MfaSettingOrigin>
     */
    private function tsConfigOrigins(
        MfaUserFacts $user,
        array $groups,
        string $option,
        string $path,
        callable $isSet,
    ): array {
        $records = [];

        foreach ($this->groupsOf($user, $groups) as $group) {
            $records[] = [$group->tsConfig, MfaSettingSource::GroupTsConfig, $group->uid, $group->title];
        }

        $records[] = [$user->ownTsConfig, MfaSettingSource::UserTsConfig, $user->uid, $user->username];

        $origins = [];
        $anySets = false;

        foreach ($records as [$tsConfig, $source, $uid, $title]) {
            $sets    = $isSet($tsConfig);
            $anySets = $anySets || $sets;

            if ($sets || $tsConfig->isConditional($option)) {
                $origins[] = new MfaSettingOrigin($source, $path, $uid, $title, !$sets);
            }
        }

        if (!$anySets) {
            $origins[] = new MfaSettingOrigin(MfaSettingSource::GlobalTsConfig, $path);
        }

        return $origins;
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
}
