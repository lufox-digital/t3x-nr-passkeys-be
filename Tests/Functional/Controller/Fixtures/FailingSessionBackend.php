<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Tests\Functional\Controller\Fixtures;

use RuntimeException;
use TYPO3\CMS\Core\Session\Backend\DatabaseSessionBackend;

/**
 * A session backend for the case that sessions of a user are still open: it
 * can be told to fail when it lists the sessions, and to remove none.
 */
final class FailingSessionBackend extends DatabaseSessionBackend
{
    public static int $workingCalls = PHP_INT_MAX;

    public static bool $removesSessions = true;

    public function getAll(): array
    {
        if (self::$workingCalls-- <= 0) {
            throw new RuntimeException('The sessions cannot be listed', 1767135600);
        }

        return parent::getAll();
    }

    public function remove(string $sessionId): bool
    {
        return self::$removesSessions && parent::remove($sessionId);
    }
}
