<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Service;

use Netresearch\NrPasskeysBe\Domain\Dto\MfaFixChange;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaFixOutcome;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaFixPlan;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaFixResult;
use Netresearch\NrPasskeysBe\Domain\Enum\MfaFixDisposition;
use Netresearch\NrPasskeysBe\Domain\Enum\MfaFixReason;
use Netresearch\NrPasskeysBe\Domain\Enum\MfaFixTarget;
use Psr\Log\LoggerInterface;
use RuntimeException;
use TYPO3\CMS\Core\Authentication\BackendUserAuthentication;
use TYPO3\CMS\Core\Configuration\ConfigurationManager;
use TYPO3\CMS\Core\Database\Connection;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use TYPO3\CMS\Core\Utility\Exception\MissingArrayPathException;
use TYPO3\CMS\Core\Utility\GeneralUtility;

use function array_filter;
use function dirname;
use function file_exists;
use function hash_equals;
use function implode;
use function is_bool;
use function is_numeric;
use function is_scalar;
use function is_string;
use function is_writable;

/**
 * Applies a plan of the MFA fix, after checking that it is still the plan of
 * the preview.
 *
 * Order: the group records first, in one DataHandler run, then settings.php
 * with the extension configuration in one write. If the core asks for a sudo
 * mode verification inside the DataHandler run (DataHandlerAuthenticationContext,
 * for mfa_providers), the exception stops the request before anything is
 * written. Every value is read back after the write; only a value read back
 * equal to the new value counts as written. The read-back covers settings.php
 * only; whether a file loaded later sets a setting back is checked by the
 * result page (MfaFixViewBuilder::withEffectiveValues()).
 */
final readonly class MfaFixApplier
{
    public function __construct(
        private ConfigurationManager $configurationManager,
        private ConnectionPool $connectionPool,
        private LoggerInterface $logger,
    ) {}

    /**
     * Whether the web server can write config/system/settings.php: the file,
     * or the directory when the file does not exist yet. The same check as the
     * core's ConfigurationManager::canWriteConfiguration().
     */
    public function isSettingsWritable(): bool
    {
        $file = $this->configurationManager->getSystemConfigurationFileLocation();

        return file_exists($file) ? is_writable($file) : is_writable(dirname($file));
    }

    /**
     * @param MfaFixPlan $plan        The plan computed again from the current state
     * @param string     $fingerprint The fingerprint of the plan the preview showed
     */
    public function apply(MfaFixPlan $plan, string $fingerprint, BackendUserAuthentication $backendUser): MfaFixResult
    {
        if (!hash_equals($plan->fingerprint(), $fingerprint) || !$plan->canApply()) {
            $this->logger->warning(
                'MFA fix not applied: the state changed since the preview',
                ['be_user' => self::uid($backendUser)],
            );

            return MfaFixResult::stale($plan);
        }

        $groupErrors    = $this->writeGroups($plan, $backendUser);
        $settingsErrors = $this->writeSettings($plan);
        $outcomes       = [];

        foreach ($plan->changes as $change) {
            $outcomes[] = $this->outcome($change, $groupErrors, $settingsErrors);
        }

        foreach ($outcomes as $outcome) {
            $context = [
                'be_user' => self::uid($backendUser),
                'target'  => $outcome->change->target->value,
                'record'  => $outcome->change->recordUid,
                'path'    => $outcome->change->path,
            ];

            if ($outcome->written) {
                $this->logger->info('MFA fix wrote a value', $context);
            } elseif ($outcome->reason === MfaFixReason::WriteFailed) {
                $this->logger->warning('MFA fix could not write a value', $context + ['message' => $outcome->message]);
            }
        }

        return MfaFixResult::applied($plan, $outcomes);
    }

    /**
     * @return string The DataHandler errors, empty when it reported none
     */
    private function writeGroups(MfaFixPlan $plan, BackendUserAuthentication $backendUser): string
    {
        $data = [];

        foreach ($plan->writableChanges() as $change) {
            if ($change->target === MfaFixTarget::GroupRecord) {
                $data['be_groups'][$change->recordUid][$change->path] = $change->newValue;
            }
        }

        if ($data === []) {
            return '';
        }

        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start($data, [], $backendUser);
        $dataHandler->process_datamap();

        // TYPO3 12.4 and 13.4 type the error log as a plain array.
        return implode(' ', array_filter($dataHandler->errorLog, is_string(...)));
    }

    /**
     * @return string The error of the settings write, empty when it succeeded or had nothing to write
     */
    private function writeSettings(MfaFixPlan $plan): string
    {
        $pairs = [];

        foreach ($plan->writableChanges() as $change) {
            if ($change->target === MfaFixTarget::SystemSetting || $change->target === MfaFixTarget::ExtensionSetting) {
                $pairs[$change->path] = $change->newValue;
            }
        }

        if ($pairs === []) {
            return '';
        }

        try {
            // Invalid paths are skipped by the core without an error; the read-back catches them.
            $this->configurationManager->setLocalConfigurationValuesByPathValuePairs($pairs);
        } catch (RuntimeException $exception) {
            // TYPO3 v12 throws a RuntimeException, v13 and v14 its subclass SettingsWriteException.
            return $exception->getMessage();
        }

        return '';
    }

    private function outcome(MfaFixChange $change, string $groupErrors, string $settingsErrors): MfaFixOutcome
    {
        if ($change->disposition !== MfaFixDisposition::Write) {
            return new MfaFixOutcome($change, false, $change->reason);
        }

        $isGroup = $change->target === MfaFixTarget::GroupRecord;
        $stored  = $isGroup ? $this->readGroupField($change->recordUid, $change->path) : $this->readSetting($change->path);

        if ($stored === $change->newValue) {
            return new MfaFixOutcome($change, true);
        }

        return new MfaFixOutcome($change, false, MfaFixReason::WriteFailed, $isGroup ? $groupErrors : $settingsErrors);
    }

    private function readGroupField(int $uid, string $field): ?string
    {
        $queryBuilder = $this->connectionPool->getQueryBuilderForTable('be_groups');
        $queryBuilder
            ->getRestrictions()
            ->removeAll();
        $value = $queryBuilder
            ->select($field)
            ->from('be_groups')
            ->where(
                $queryBuilder
                    ->expr()
                    ->eq('uid', $queryBuilder->createNamedParameter($uid, Connection::PARAM_INT)),
            )
            ->executeQuery()
            ->fetchOne();

        return is_scalar($value) ? (string) $value : null;
    }

    private function readSetting(string $path): ?string
    {
        try {
            $value = $this->configurationManager->getLocalConfigurationValueByPath($path);
        } catch (MissingArrayPathException) {
            return null;
        }

        if (is_bool($value)) {
            return $value ? '1' : '0';
        }

        return is_scalar($value) ? (string) $value : null;
    }

    private static function uid(BackendUserAuthentication $backendUser): int
    {
        $uid = $backendUser->user['uid'] ?? 0;

        return is_numeric($uid) ? (int) $uid : 0;
    }
}
