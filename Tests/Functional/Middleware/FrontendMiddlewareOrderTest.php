<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Tests\Functional\Middleware;

use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\Attributes\Test;
use TYPO3\CMS\Core\Http\MiddlewareStackResolver;
use TYPO3\CMS\Core\Information\Typo3Version;
use TYPO3\TestingFramework\Core\Functional\FunctionalTestCase;

use function array_filter;
use function array_keys;
use function array_reverse;
use function array_values;
use function in_array;
use function iterator_to_array;

/**
 * TYPO3 declares no order between its site resolver and its eID handler. The
 * sorted stack of the core runs the site resolver first as of version 13, and
 * the eID handler first in version 12. eID endpoints of other extensions rely
 * on that order, so the middlewares of this extension must leave it alone.
 */
#[CoversNothing]
final class FrontendMiddlewareOrderTest extends FunctionalTestCase
{
    protected array $coreExtensionsToLoad = ['setup'];

    protected array $testExtensionsToLoad = ['netresearch/nr-passkeys-be'];

    #[Test]
    public function theOrderOfSiteResolverAndEidHandlerIsThatOfTheCore(): void
    {
        $core     = ['typo3/cms-frontend/site', 'typo3/cms-frontend/eid'];
        $expected = [
            'netresearch/nr-passkeys-be/related-origins-document',
            ...((new Typo3Version())->getMajorVersion() >= 13 ? $core : array_reverse($core)),
        ];

        // The resolver returns the middleware that runs last first.
        $stack = array_reverse(
            array_keys(iterator_to_array($this
                ->get(MiddlewareStackResolver::class)
                ->resolve('frontend'))),
        );

        self::assertSame(
            $expected,
            array_values(array_filter($stack, static fn (string $name): bool => in_array($name, $expected, true))),
        );
    }
}
