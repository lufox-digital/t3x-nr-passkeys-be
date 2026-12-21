<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Tests\Functional\Controller;

use Netresearch\NrPasskeysBe\Controller\EmailConfirmationController;
use Netresearch\NrPasskeysBe\Service\EmailConfirmationService;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use Psr\Http\Message\ResponseInterface;
use TYPO3\CMS\Core\Authentication\BackendUserAuthentication;
use TYPO3\CMS\Core\Cache\Backend\NullBackend;
use TYPO3\CMS\Core\Cache\Backend\TransientMemoryBackend;
use TYPO3\CMS\Core\Http\ServerRequest;
use TYPO3\TestingFramework\Core\Functional\FunctionalTestCase;

use function json_decode;
use function json_encode;
use function preg_match;
use function quoted_printable_decode;
use function rewind;
use function stream_get_contents;
use function stream_get_meta_data;
use function tmpfile;

/**
 * The JSON endpoint behind the code dialog of the passkey registration in the
 * user settings.
 */
#[CoversClass(EmailConfirmationController::class)]
final class EmailConfirmationControllerTest extends FunctionalTestCase
{
    protected array $coreExtensionsToLoad = ['setup'];

    protected array $testExtensionsToLoad = ['netresearch/nr-passkeys-be'];

    protected array $configurationToUseInTestInstance = [
        'EXTENSIONS' => ['nr_passkeys_be' => ['mfaSetupEmailConfirmation' => '1']],
        'SYS'        => [
            'sitename' => 'Example backend',
            'caching'  => [
                'cacheConfigurations' => [
                    'nr_passkeys_be_nonce'     => ['backend' => TransientMemoryBackend::class],
                    'nr_passkeys_be_ratelimit' => ['backend' => NullBackend::class],
                ],
            ],
        ],
    ];

    /** @var resource */
    private mixed $mailbox;

    protected function setUp(): void
    {
        parent::setUp();
        $this->importCSVDataSet(__DIR__ . '/../../Fixtures/be_users.csv');
        $mailbox = tmpfile();
        self::assertIsResource($mailbox);
        $this->mailbox                                                = $mailbox;
        $GLOBALS['TYPO3_CONF_VARS']['MAIL']['transport']              = 'mbox';
        $GLOBALS['TYPO3_CONF_VARS']['MAIL']['transport_mbox_file']    = stream_get_meta_data($mailbox)['uri'];
        $GLOBALS['TYPO3_CONF_VARS']['MAIL']['defaultMailFromAddress'] = 'no-reply@example.test';
        $this
            ->getConnectionPool()
            ->getConnectionForTable('be_users')
            ->update(
                'be_users',
                ['email' => 'owner@example.test'],
                ['uid' => 1],
            );
        $this->setUpBackendUser(1);
    }

    #[Test]
    public function aCodeIsSentAndAcceptedAndThenTheSessionIsConfirmed(): void
    {
        $sent = $this->post(['step' => 'send']);
        self::assertSame(200, $sent->getStatusCode());
        self::assertSame(['status' => 'sent'], $this->json($sent));

        $verified = $this->post(['step' => 'verify', 'code' => $this->mailedCode()]);
        self::assertSame(200, $verified->getStatusCode());
        self::assertSame(['status' => 'ok'], $this->json($verified));
        self::assertTrue($this
            ->get(EmailConfirmationService::class)
            ->isConfirmed($this->user()));
    }

    #[Test]
    public function aWrongCodeIsAnswered422WithTheMessage(): void
    {
        $this->post(['step' => 'send']);

        $response = $this->post(['step' => 'verify', 'code' => $this->mailedCode() === '000000' ? '000001' : '000000']);

        self::assertSame(422, $response->getStatusCode());
        self::assertSame('The code is not correct.', $this->json($response)['error']);
        self::assertSame('wrongCode', $this->json($response)['failure']);
        self::assertFalse($this
            ->get(EmailConfirmationService::class)
            ->isConfirmed($this->user()));
    }

    #[Test]
    public function aSecondMailWithinAMinuteIsAnswered429WithTheWait(): void
    {
        $this->post(['step' => 'send']);

        $response = $this->post(['step' => 'send']);

        self::assertSame(429, $response->getStatusCode());
        self::assertSame(
            1,
            preg_match('/^Too many codes were requested\. Wait \d+ seconds before/', $this->json($response)['error']),
        );
    }

    #[Test]
    public function withoutAnAddressTheAnswerNamesTheProblem(): void
    {
        $this
            ->getConnectionPool()
            ->getConnectionForTable('be_users')
            ->update('be_users', ['email' => ''], ['uid' => 1]);

        $response = $this->post(['step' => 'send']);

        self::assertSame(422, $response->getStatusCode());
        self::assertSame('noAddress', $this->json($response)['failure']);
    }

    #[Test]
    public function withoutAnAuthenticatedUserTheAnswerIs401(): void
    {
        unset($GLOBALS['BE_USER']);

        $response = $this->post(['step' => 'send']);

        self::assertSame(401, $response->getStatusCode());
        self::assertSame(['error' => 'Not authenticated'], $this->json($response));
        self::assertSame('', $this->mailbox());
    }

    #[Test]
    public function inASwitchUserSessionNoCodeIsSent(): void
    {
        $user       = $this->createStub(BackendUserAuthentication::class);
        $user->user = ['uid' => 1, 'username' => 'owner'];
        $user
            ->method('isAdmin')
            ->willReturn(false);
        $user
            ->method('getOriginalUserIdWhenInSwitchUserMode')
            ->willReturn(99);
        $GLOBALS['BE_USER'] = $user;

        $response = $this->post(['step' => 'send']);

        self::assertSame(400, $response->getStatusCode());
        self::assertSame(['error' => 'Email confirmation is not available.'], $this->json($response));
        self::assertSame('', $this->mailbox());
    }

    #[Test]
    public function anUnknownStepIsABadRequest(): void
    {
        self::assertSame(400, $this
            ->post(['step' => 'other'])
            ->getStatusCode());
    }

    /**
     * @param array<string, string> $body
     */
    private function post(array $body): ResponseInterface
    {
        $request = (new ServerRequest('https://typo3-testing.local/typo3/ajax/passkeys/manage/email-code', 'POST'))
            ->withHeader(
                'Content-Type',
                'application/json',
            )
            ->withParsedBody($body);

        return $this
            ->get(EmailConfirmationController::class)
            ->codeAction($request);
    }

    /**
     * @return array<string, mixed>
     */
    private function json(ResponseInterface $response): array
    {
        $data = json_decode((string) $response->getBody(), true, 8, JSON_THROW_ON_ERROR);
        self::assertIsArray($data, (string) json_encode($data));

        return $data;
    }

    private function user(): BackendUserAuthentication
    {
        $user = $GLOBALS['BE_USER'];
        self::assertInstanceOf(BackendUserAuthentication::class, $user);

        return $user;
    }

    private function mailbox(): string
    {
        rewind($this->mailbox);
        $mail = stream_get_contents($this->mailbox);
        self::assertIsString($mail);

        return $mail;
    }

    private function mailedCode(): string
    {
        $mail = $this->mailbox();
        self::assertSame(1, preg_match('/ is (\d{6})\. It is valid/', quoted_printable_decode($mail), $match));

        return $match[1];
    }
}
