<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Controller;

use Netresearch\NrPasskeysBe\Domain\Dto\MfaDiagnosis;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaFixChange;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaFixOutcome;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaFixPlan;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaFixResult;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaFixUncoveredUser;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaGroupSettings;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaSetting;
use Netresearch\NrPasskeysBe\Domain\Enum\EnforcementLevel;
use Netresearch\NrPasskeysBe\Domain\Enum\MfaFixDisposition;
use Netresearch\NrPasskeysBe\Domain\Enum\MfaFixReason;
use Netresearch\NrPasskeysBe\Domain\Enum\MfaFixTarget;
use Netresearch\NrPasskeysBe\Service\MfaFixPlanner;
use Netresearch\NrPasskeysBe\Utility\TranslationTrait;
use TYPO3\CMS\Backend\Routing\UriBuilder;

use function array_map;
use function count;
use function in_array;
use function is_array;
use function is_string;
use function sprintf;

/**
 * Turns a plan or a result of the MFA fix into the variables of the templates
 * MfaFix and MfaFixResult.
 */
final readonly class MfaFixViewBuilder
{
    use TranslationTrait;

    /** Default of passkey_grace_period_days in the TCA of be_groups. */
    private const DEFAULT_GRACE_DAYS = 14;

    public function __construct(private UriBuilder $uriBuilder) {}

    /**
     * @return array<string, mixed>
     */
    public function preview(MfaDiagnosis $diagnosis, MfaFixPlan $plan, string $formToken, bool $stale): array
    {
        $returnUrl = (string) $this->uriBuilder->buildUriFromRoute('admin_passkeys.mfaFix', $plan->request->toParameters());

        return [
            'goal'           => $plan->request->goal->value,
            'request'        => $plan->request->toParameters(),
            'groupOptions'   => $this->groupOptions($diagnosis, $plan->request->groupUid),
            'levelOptions'   => $this->levelOptions($plan->request->level),
            'graceDaysValue' => $plan->request->graceDays > 0 ? $plan->request->graceDays : self::DEFAULT_GRACE_DAYS,
            'graceDaysMin'   => MfaFixPlanner::GRACE_DAYS_MIN,
            'graceDaysMax'   => MfaFixPlanner::GRACE_DAYS_MAX,
            'errors'         => array_map(fn (string $key): string => $this->translate($key, $key), $plan->errors),
            'changes'        => array_map(fn (MfaFixChange $change): array => $this->changeRow($change, $returnUrl), $plan->changes),
            'uncoveredUsers' => array_map(
                fn (MfaFixUncoveredUser $user): array => [
                    'uid'      => $user->uid,
                    'username' => $user->username,
                    'reason'   => $this->reasonText($user->reason),
                    'editUrl'  => $this->editUrl('be_users', $user->uid, $returnUrl),
                ],
                $plan->uncoveredUsers,
            ),
            'writableCount' => count($plan->writableChanges()),
            'canApply'      => $plan->canApply(),
            'fingerprint'   => $plan->fingerprint(),
            'formToken'     => $formToken,
            'stale'         => $stale,
            'previewUrl'    => (string) $this->uriBuilder->buildUriFromRoute('admin_passkeys.mfaFix'),
            'applyUrl'      => (string) $this->uriBuilder->buildUriFromRoute('admin_passkeys.mfaFixApply'),
            'mfaUrl'        => (string) $this->uriBuilder->buildUriFromRoute('admin_passkeys.mfa'),
        ];
    }

    /**
     * Rows of the result page, kept as plain arrays so that they can wait in
     * the backend user session until the page after the redirect shows them.
     *
     * @return list<array<string, bool|int|string>>
     */
    public function resultRows(MfaFixResult $result): array
    {
        $returnUrl = (string) $this->uriBuilder->buildUriFromRoute('admin_passkeys.mfa');

        return array_map(
            fn (MfaFixOutcome $outcome): array => [
                'written'     => $outcome->written,
                'writtenFlag' => $outcome->written ? '1' : '0',
                'status'      => $this->translate(
                    $outcome->written ? 'mfaFix.status.written' : 'mfaFix.status.notWritten',
                    $outcome->written ? 'Written' : 'Not written',
                ),
                'badgeClass' => self::badgeClass($outcome),
                'reason'     => $this->reasonText($outcome->reason),
                'message'    => $outcome->message,
            ] + $this->changeRow($outcome->change, $returnUrl),
            $result->outcomes,
        );
    }

    /**
     * The result rows checked against the configuration in effect. The page
     * after the redirect runs in a new request that has loaded settings.php and
     * then config/system/additional.php again. A setting written into
     * settings.php whose value in effect is not the new value is set back by a
     * file loaded later; its row says so and carries the line for
     * additional.php. The applier cannot see this: it reads back settings.php
     * only, and the plan sees no override when the later file sets the same
     * value as settings.php.
     *
     * @param array<mixed> $rows Rows of resultRows(), as kept in the session
     *
     * @return array<mixed>
     */
    public function withEffectiveValues(array $rows, MfaDiagnosis $diagnosis): array
    {
        $checked = [];

        foreach ($rows as $key => $row) {
            $checked[$key] = is_array($row) ? $this->withEffectiveValue($row, $diagnosis) : $row;
        }

        return $checked;
    }

    /**
     * @param array<mixed> $row
     *
     * @return array<mixed>
     */
    private function withEffectiveValue(array $row, MfaDiagnosis $diagnosis): array
    {
        $target  = $row['target'] ?? null;
        $path    = $row['setting'] ?? null;
        $value   = $row['newValue'] ?? null;
        $setting = is_string($path) ? self::setting($diagnosis, $path) : null;

        if (($row['written'] ?? false) !== true || !in_array($target, [MfaFixTarget::SystemSetting->value, MfaFixTarget::ExtensionSetting->value], true) || !is_string($path) || !is_string($value) || !$setting instanceof MfaSetting || $setting->effectiveValue === $value) {
            return $row;
        }

        return [
            'status'     => $this->translate('mfaFix.status.overridden', 'Written, not in effect'),
            'badgeClass' => 'badge-warning',
            'reason'     => sprintf(
                $this->translate('mfaFix.reason.overriddenAfterWrite', 'overriddenAfterWrite'),
                $setting->effectiveValue,
            ),
            'snippet' => MfaFixPlanner::additionalConfigurationLine($path, $value),
        ] + $row;
    }

    private static function setting(MfaDiagnosis $diagnosis, string $path): ?MfaSetting
    {
        $policy = $diagnosis->policy;

        foreach ([$policy->requireMfa, $policy->recommendedMfaProvider, ...$policy->extensionSettings] as $setting) {
            if ($setting->path === $path) {
                return $setting;
            }
        }

        return null;
    }

    /**
     * @return array<string, bool|int|string>
     */
    private function changeRow(MfaFixChange $change, string $returnUrl): array
    {
        return [
            'target'           => $change->target->value,
            'targetLabel'      => $this->translate('mfaFix.target.' . $change->target->value, $change->target->value),
            'setting'          => $change->path,
            'recordUid'        => $change->recordUid,
            'recordTitle'      => $change->recordTitle,
            'recordHidden'     => $change->recordHidden,
            'recordEditUrl'    => $change->recordTable === '' ? '' : $this->editUrl($change->recordTable, $change->recordUid, $returnUrl),
            'oldValue'         => $change->oldValue,
            'newValue'         => $change->newValue,
            'disposition'      => $change->disposition->value,
            'dispositionLabel' => $this->translate('mfaFix.disposition.' . $change->disposition->value, $change->disposition->value),
            'dispositionClass' => match ($change->disposition) {
                MfaFixDisposition::Write   => 'badge-success',
                MfaFixDisposition::Snippet => 'badge-warning',
                MfaFixDisposition::Denied  => 'badge-danger',
                MfaFixDisposition::Skipped => 'badge-default',
            },
            'reason'      => $this->reasonText($change->reason),
            'snippet'     => $change->snippet,
            'writtenFlag' => '',
            'message'     => '',
            'snippetFile' => match ($change->target) {
                MfaFixTarget::SystemSetting, MfaFixTarget::ExtensionSetting => 'config/system/additional.php',
                MfaFixTarget::TsConfig                                      => 'TSconfig',
                MfaFixTarget::GroupRecord                                   => '',
            },
        ];
    }

    private static function badgeClass(MfaFixOutcome $outcome): string
    {
        return match (true) {
            $outcome->written                              => 'badge-success',
            $outcome->reason === MfaFixReason::WriteFailed => 'badge-danger',
            default                                        => 'badge-warning',
        };
    }

    private function reasonText(MfaFixReason $reason): string
    {
        return $reason === MfaFixReason::None ? '' : $this->translate('mfaFix.reason.' . $reason->value, $reason->value);
    }

    /**
     * @return list<array{value: int, label: string, selected: bool}>
     */
    private function groupOptions(MfaDiagnosis $diagnosis, int $selected): array
    {
        $options = [];

        foreach ($diagnosis->groups as $group) {
            $options[] = ['value' => $group->uid, 'label' => $this->groupLabel($group), 'selected' => $group->uid === $selected];
        }

        return $options;
    }

    private function groupLabel(MfaGroupSettings $group): string
    {
        $label = sprintf('%s [%d]', $group->title, $group->uid);

        return $group->hidden ? $label . ' (' . $this->translate('mfaFix.group.hidden', 'hidden') . ')' : $label;
    }

    /**
     * @return list<array{value: string, label: string, selected: bool}>
     */
    private function levelOptions(string $selected): array
    {
        $options = [];

        foreach (EnforcementLevel::cases() as $level) {
            $options[] = [
                'value'    => $level->value,
                'label'    => $this->translate('enforcement.level.' . $level->value, $level->name),
                'selected' => $level->value === $selected,
            ];
        }

        return $options;
    }

    private function editUrl(string $table, int $uid, string $returnUrl): string
    {
        return (string) $this->uriBuilder->buildUriFromRoute(
            'record_edit',
            ['edit[' . $table . '][' . $uid . ']' => 'edit', 'returnUrl' => $returnUrl],
        );
    }
}
