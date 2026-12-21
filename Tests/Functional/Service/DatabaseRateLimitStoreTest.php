<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Tests\Functional\Service;

use Netresearch\NrPasskeysBe\Service\DatabaseRateLimitStore;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use TYPO3\TestingFramework\Core\Functional\FunctionalTestCase;

#[CoversClass(DatabaseRateLimitStore::class)]
final class DatabaseRateLimitStoreTest extends FunctionalTestCase
{
    protected array $coreExtensionsToLoad = ['setup'];

    protected array $testExtensionsToLoad = ['netresearch/nr-passkeys-be'];

    #[Test]
    public function theSecondsUntilExpiryCountDownFromTheLifetimeOfTheCounter(): void
    {
        $store = $this->get(DatabaseRateLimitStore::class);
        self::assertTrue($store->increment('wait-key', 'wait-group', 120, 5));

        $seconds = $store->secondsUntilExpiry('wait-key');

        self::assertGreaterThan(110, $seconds);
        self::assertLessThanOrEqual(120, $seconds);
    }

    #[Test]
    public function aKeyWithoutACounterHasNoWait(): void
    {
        self::assertSame(0, $this
            ->get(DatabaseRateLimitStore::class)
            ->secondsUntilExpiry('unknown-key'));
    }

    #[Test]
    public function aCounterThatHasExpiredHasNoWaitLeft(): void
    {
        $store = $this->get(DatabaseRateLimitStore::class);
        $store->increment('expired-key', 'expired-group', 120, 5);
        $this
            ->getConnectionPool()
            ->getConnectionForTable('tx_nrpasskeysbe_rate_limit')
            ->update(
                'tx_nrpasskeysbe_rate_limit',
                ['expires_at' => 1],
                ['key_hash' => 'expired-key'],
            );

        self::assertSame(0, $store->secondsUntilExpiry('expired-key'));
    }
}
