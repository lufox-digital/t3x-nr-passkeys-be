<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Tests\Unit\Service;

use Netresearch\NrPasskeysBe\Service\UserSessionService;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;
use RuntimeException;
use TYPO3\CMS\Core\Session\Backend\SessionBackendInterface;
use TYPO3\CMS\Core\Session\SessionManager;

/**
 * The success path runs against the core in
 * Tests/Functional/Controller/EndOtherSessionsTest.
 */
#[CoversClass(UserSessionService::class)]
final class UserSessionServiceTest extends TestCase
{
    #[Test]
    public function aFailingSessionBackendIsLoggedWithTheUid(): void
    {
        $sessionManager = $this->createStub(SessionManager::class);
        $sessionManager
            ->method('getSessionBackend')
            ->willThrowException(new RuntimeException('failed'));
        $logger = $this->createMock(LoggerInterface::class);
        $logger
            ->expects(self::once())
            ->method('error')
            ->with(
                'Backend sessions could not be ended',
                ['be_user_uid' => 42, 'error' => 'failed'],
            );

        self::assertFalse((new UserSessionService($sessionManager, $logger))->endSessions(42));
    }

    #[Test]
    public function sessionsThatAreStillOpenAreLoggedWithTheirNumber(): void
    {
        $backend = $this->createStub(SessionBackendInterface::class);
        $backend
            ->method('getAll')
            ->willReturn(
                [['ses_id' => 'a', 'ses_userid' => '42'], ['ses_id' => 'b', 'ses_userid' => 7]],
            );
        $sessionManager = $this->createStub(SessionManager::class);
        $sessionManager
            ->method('getSessionBackend')
            ->willReturn($backend);
        $logger = $this->createMock(LoggerInterface::class);
        $logger
            ->expects(self::once())
            ->method('error')
            ->with(
                'Backend sessions could not be ended',
                ['be_user_uid' => 42, 'open_sessions' => 1],
            );

        self::assertFalse((new UserSessionService($sessionManager, $logger))->endSessions(42));
    }
}
