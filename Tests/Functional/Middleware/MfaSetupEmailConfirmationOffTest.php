<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Tests\Functional\Middleware;

use Netresearch\NrPasskeysBe\Middleware\MfaSetupEmailConfirmation;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;
use TYPO3\CMS\Backend\Routing\Route;
use TYPO3\CMS\Core\Cache\Backend\NullBackend;
use TYPO3\CMS\Core\Cache\Backend\TransientMemoryBackend;
use TYPO3\CMS\Core\Http\HtmlResponse;
use TYPO3\CMS\Core\Http\ServerRequest;
use TYPO3\TestingFramework\Core\Functional\FunctionalTestCase;

/**
 * The option is off by default: no request that adds a second factor is held back.
 */
#[CoversClass(MfaSetupEmailConfirmation::class)]
final class MfaSetupEmailConfirmationOffTest extends FunctionalTestCase
{
    protected array $coreExtensionsToLoad = ['setup'];

    protected array $testExtensionsToLoad = ['netresearch/nr-passkeys-be'];

    protected array $configurationToUseInTestInstance = [
        'SYS' => [
            'caching' => [
                'cacheConfigurations' => [
                    'nr_passkeys_be_nonce'     => ['backend' => TransientMemoryBackend::class],
                    'nr_passkeys_be_ratelimit' => ['backend' => NullBackend::class],
                ],
            ],
        ],
    ];

    #[Test]
    public function everyRequestReachesTheCore(): void
    {
        $this->importCSVDataSet(__DIR__ . '/../../Fixtures/be_users.csv');
        $this->setUpBackendUser(1);
        $reached = [];

        foreach ([
            ['setup_mfa', 'POST', 'action=activate'],
            ['mfa', 'GET', 'action=setup&identifier=totp'],
            ['ajax_passkeys_manage_registration_options', 'POST', ''],
        ] as [$route, $method, $query]) {
            $request = (new ServerRequest('https://typo3-testing.local/typo3/x?' . $query, $method))->withAttribute(
                'route',
                (new Route('/' . $route, []))->setOption('_identifier', $route),
            );
            $this
                ->get(MfaSetupEmailConfirmation::class)
                ->process(
                    $request,
                    new class ($reached) implements RequestHandlerInterface {
                        /** @param list<string> $reached */
                        public function __construct(private array &$reached) {}

                        public function handle(ServerRequestInterface $request): ResponseInterface
                        {
                            $route           = $request->getAttribute('route');
                            $this->reached[] = $route instanceof Route ? (string) $route->getOption('_identifier') : '';

                            return new HtmlResponse('core');
                        }
                    },
                );
        }

        self::assertSame(['setup_mfa', 'mfa', 'ajax_passkeys_manage_registration_options'], $reached);
    }
}
