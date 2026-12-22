<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Tests\Functional\Controller;

use Netresearch\NrPasskeysBe\Controller\SudoModeController;
use Netresearch\NrPasskeysBe\EventListener\VerifySudoModeWithPasskey;
use Netresearch\NrPasskeysBe\Service\SudoModeTokenService;
use Netresearch\NrPasskeysBe\Service\SudoModeTotpService;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use Psr\Http\Message\ResponseInterface;
use TYPO3\CMS\Backend\Security\SudoMode\Access\AccessClaim;
use TYPO3\CMS\Backend\Security\SudoMode\Access\ServerRequestInstruction;
use TYPO3\CMS\Backend\Security\SudoMode\Event\SudoModeVerifyEvent;
use TYPO3\CMS\Core\Authentication\Mfa\Provider\Totp;
use TYPO3\CMS\Core\Cache\Backend\TransientMemoryBackend;
use TYPO3\CMS\Core\Context\Context;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\Http\ServerRequest;
use TYPO3\TestingFramework\Core\Functional\FunctionalTestCase;

use function class_exists;
use function in_array;
use function intdiv;
use function is_array;
use function is_numeric;
use function is_string;
use function json_decode;
use function json_encode;
use function time;

/**
 * A user whose only second factor is an authenticator app confirms sudo mode
 * with its code: the core TOTP provider checks it, the token of the answer
 * passes the listener of the core event.
 */
#[CoversClass(SudoModeController::class)]
#[CoversClass(SudoModeTotpService::class)]
final class SudoModeTotpTest extends FunctionalTestCase
{
    private const SECRET = 'JBSWY3DPEHPK3PXP';

    private const REFUSED = 'Verification failed';

    protected array $coreExtensionsToLoad = ['setup'];

    protected array $testExtensionsToLoad = ['netresearch/nr-passkeys-be'];

    protected array $configurationToUseInTestInstance = [
        'SYS' => [
            'caching' => [
                'cacheConfigurations' => [
                    'nr_passkeys_be_nonce'     => ['backend' => TransientMemoryBackend::class],
                    'nr_passkeys_be_ratelimit' => ['backend' => TransientMemoryBackend::class],
                ],
            ],
        ],
    ];

    protected function setUp(): void
    {
        parent::setUp();

        if (!class_exists(SudoModeVerifyEvent::class)) {
            self::markTestSkipped('This core does not dispatch SudoModeVerifyEvent.');
        }

        $this->importCSVDataSet(__DIR__ . '/../../Fixtures/be_users.csv');
        $this->logInWith(['active' => true, 'secret' => self::SECRET, 'attempts' => 0]);
    }

    protected function tearDown(): void
    {
        unset($GLOBALS['BE_USER']);
        parent::tearDown();
    }

    /**
     * @param array<string, mixed>|null $totp
     */
    private function logInWith(?array $totp, int $uid = 5, string $tsConfig = ''): void
    {
        $connection = $this
            ->get(ConnectionPool::class)
            ->getConnectionForTable('be_users');

        // The session starts without the provider: the core would ask for the
        // code of the login here.
        $connection->update('be_users', ['mfa' => '', 'TSconfig' => $tsConfig], ['uid' => $uid]);
        $backendUser = $this->setUpBackendUser($uid);
        self::assertIsArray($backendUser->user);

        $mfa = $totp === null ? '' : json_encode(['totp' => $totp], JSON_THROW_ON_ERROR);
        $connection->update('be_users', ['mfa' => $mfa], ['uid' => $uid]);
        $backendUser->user['mfa'] = $mfa;
    }

    private function currentCode(): string
    {
        $now = $this
            ->get(Context::class)
            ->getPropertyFromAspect('date', 'timestamp');
        self::assertIsInt($now);

        return (new Totp(self::SECRET))->generateTotp(intdiv($now, 30));
    }

    private function wrongCode(): string
    {
        // Differs from the codes of the current, previous and next interval.
        $now = $this
            ->get(Context::class)
            ->getPropertyFromAspect('date', 'timestamp');
        self::assertIsInt($now);
        $totp  = new Totp(self::SECRET);
        $valid = [];

        foreach ([-1, 0, 1] as $offset) {
            $valid[] = $totp->generateTotp(intdiv($now, 30) + $offset);
        }

        foreach (['000000', '111111', '222222', '333333'] as $candidate) {
            if (!in_array($candidate, $valid, true)) {
                return $candidate;
            }
        }

        self::fail('No wrong code found');
    }

    private function submit(string $code): ResponseInterface
    {
        $request = (new ServerRequest('https://example.com/typo3/ajax/passkeys/sudo-mode/totp', 'POST'))->withParsedBody(
            ['claim' => 'claim-1', 'code' => $code],
        );

        return $this
            ->get(SudoModeController::class)
            ->totpAction($request);
    }

    /**
     * @return array<mixed>
     */
    private function json(ResponseInterface $response): array
    {
        $data = json_decode((string) $response->getBody(), true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($data);

        return $data;
    }

    private function storedAttempts(): int
    {
        $mfa = $this
            ->get(ConnectionPool::class)
            ->getConnectionForTable('be_users')
            ->select(['mfa'], 'be_users', ['uid' => 5])
            ->fetchOne();
        self::assertIsString($mfa);
        $data = json_decode($mfa, true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($data);
        $totp     = $data['totp'] ?? null;
        $attempts = is_array($totp) ? $totp['attempts'] ?? null : null;

        return is_numeric($attempts) ? (int) $attempts : -1;
    }

    private function offersTotp(): bool
    {
        $response = $this
            ->get(SudoModeController::class)
            ->optionsAction(
                new ServerRequest('https://example.com/typo3/ajax/passkeys/sudo-mode/options', 'POST'),
            );

        return $this->json($response)['totp'] === true;
    }

    private function confirms(string $token, string $claimId): bool
    {
        $claim = new AccessClaim($this->createStub(ServerRequestInstruction::class), time() + 300, null, $claimId);
        $event = new SudoModeVerifyEvent($claim, $token, false);
        (new VerifySudoModeWithPasskey($this->get(SudoModeTokenService::class)))($event);

        return $event->isVerified();
    }

    #[Test]
    public function theCodeOfTheAppConfirmsTheClaimOnce(): void
    {
        self::assertTrue($this->offersTotp());

        $response = $this->submit($this->currentCode());

        self::assertSame(200, $response->getStatusCode());
        $token = $this->json($response)['token'] ?? null;
        self::assertTrue(is_string($token));
        self::assertTrue($this->confirms($token, 'claim-1'));
        self::assertFalse($this->confirms($token, 'claim-1'), 'The token counts once');
    }

    #[Test]
    public function theTokenOfACodeCountsForItsClaimOnly(): void
    {
        $token = $this->json($this->submit($this->currentCode()))['token'] ?? null;

        self::assertTrue(is_string($token));
        self::assertFalse($this->confirms($token, 'claim-2'));
    }

    #[Test]
    public function wrongCodesCountInTheCoreAndLockTheApp(): void
    {
        self::assertSame(
            ['error' => self::REFUSED, 'locked' => false],
            $this->json($this->submit($this->wrongCode())),
        );
        self::assertSame(1, $this->storedAttempts());
        self::assertSame(
            ['error' => self::REFUSED, 'locked' => false],
            $this->json($this->submit($this->wrongCode())),
        );
        self::assertSame(
            ['error' => self::REFUSED, 'locked' => true],
            $this->json($this->submit($this->wrongCode())),
        );
        self::assertSame(3, $this->storedAttempts());

        self::assertFalse($this->offersTotp());
        self::assertSame(403, $this
            ->submit($this->currentCode())
            ->getStatusCode(), 'A locked app confirms nothing');
    }

    #[Test]
    public function aCorrectCodeResetsTheAttempts(): void
    {
        $this->submit($this->wrongCode());
        self::assertSame(200, $this
            ->submit($this->currentCode())
            ->getStatusCode());

        self::assertSame(0, $this->storedAttempts());
    }

    #[Test]
    public function withoutAnActiveAppNoCodeIsAccepted(): void
    {
        foreach ([null, ['active' => false, 'secret' => self::SECRET]] as $totp) {
            $this->logInWith($totp);

            self::assertFalse($this->offersTotp());
            self::assertSame(403, $this
                ->submit($this->currentCode())
                ->getStatusCode());
        }
    }

    #[Test]
    public function anAppThatTsConfigDisablesConfirmsNothing(): void
    {
        $this->logInWith(
            ['active' => true, 'secret' => self::SECRET, 'attempts' => 0],
            5,
            'auth.mfa.disableProviders = recovery-codes,totp',
        );

        self::assertFalse($this->offersTotp());
        self::assertSame(403, $this
            ->submit($this->currentCode())
            ->getStatusCode());
    }

    #[Test]
    public function anotherDisabledProviderLeavesTheAppOnOffer(): void
    {
        $this->logInWith(
            ['active' => true, 'secret' => self::SECRET, 'attempts' => 0],
            5,
            'auth.mfa.disableProviders = recovery-codes',
        );

        self::assertTrue($this->offersTotp());
    }

    #[Test]
    public function theGroupsOfAnEditorDecideWhetherTheAppCounts(): void
    {
        $groups = $this
            ->get(ConnectionPool::class)
            ->getConnectionForTable('be_groups');
        $groups->insert('be_groups', ['uid' => 1, 'pid' => 0, 'title' => 'Editors', 'mfa_providers' => 'passkey']);
        $totp = ['active' => true, 'secret' => self::SECRET, 'attempts' => 0];
        $this->logInWith($totp, 1);

        self::assertFalse($this->offersTotp());
        self::assertSame(403, $this
            ->submit($this->currentCode())
            ->getStatusCode());

        $groups->update('be_groups', ['mfa_providers' => 'passkey,totp'], ['uid' => 1]);
        $this->logInWith($totp, 1);

        self::assertTrue($this->offersTotp());
        self::assertSame(200, $this
            ->submit($this->currentCode())
            ->getStatusCode());
    }
}
