<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Tests\Functional\Controller;

use Netresearch\NrPasskeysBe\Controller\EmailConfirmationController;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use TYPO3\CMS\Core\Cache\Backend\NullBackend;
use TYPO3\CMS\Core\Cache\Backend\TransientMemoryBackend;
use TYPO3\CMS\Core\Http\ServerRequest;
use TYPO3\TestingFramework\Core\Functional\FunctionalTestCase;

use function json_decode;

/**
 * The option is off by default: the endpoint sends no code.
 */
#[CoversClass(EmailConfirmationController::class)]
final class EmailConfirmationControllerOffTest extends FunctionalTestCase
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
    public function noCodeIsSentWhenTheOptionIsOff(): void
    {
        $this->importCSVDataSet(__DIR__ . '/../../Fixtures/be_users.csv');
        $this->setUpBackendUser(1);
        $request = (new ServerRequest('https://typo3-testing.local/typo3/ajax/passkeys/manage/email-code', 'POST'))
            ->withHeader(
                'Content-Type',
                'application/json',
            )
            ->withParsedBody(['step' => 'send']);

        $response = $this
            ->get(EmailConfirmationController::class)
            ->codeAction($request);

        self::assertSame(400, $response->getStatusCode());
        self::assertSame(
            ['error' => 'Email confirmation is not available.'],
            json_decode((string) $response->getBody(), true, 8, JSON_THROW_ON_ERROR),
        );
    }
}
