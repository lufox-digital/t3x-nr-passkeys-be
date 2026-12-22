<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Tests\Unit\Controller;

use Netresearch\NrPasskeysBe\Controller\BackendUserTrait;
use PHPUnit\Framework\Attributes\CoversTrait;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

#[CoversTrait(BackendUserTrait::class)]
final class BackendUserTraitTest extends TestCase
{
    private mixed $backendUser;

    private object $subject;

    protected function setUp(): void
    {
        parent::setUp();
        $this->backendUser = $GLOBALS['BE_USER'] ?? null;
        unset($GLOBALS['BE_USER']);
        $this->subject = new class {
            use BackendUserTrait;

            public function callIsSwitchUserMode(): bool
            {
                return $this->isSwitchUserMode();
            }

            public function callIsManagementAllowedFor(int $targetUid): bool
            {
                return $this->isManagementAllowedFor($targetUid);
            }
        };
    }

    protected function tearDown(): void
    {
        $GLOBALS['BE_USER'] = $this->backendUser;
        parent::tearDown();
    }

    #[Test]
    public function withoutABackendUserTheSessionIsNoSwitchUserSession(): void
    {
        self::assertFalse($this->subject->callIsSwitchUserMode());
    }

    #[Test]
    public function withoutABackendUserNoPasskeyMayBeManaged(): void
    {
        self::assertFalse($this->subject->callIsManagementAllowedFor(1));
    }
}
