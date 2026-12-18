<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Tests\Functional\Authentication;

use Netresearch\NrPasskeysBe\Authentication\PasskeyAuthenticationService;
use Netresearch\NrPasskeysBe\Domain\Dto\VerifiedAssertion;
use Netresearch\NrPasskeysBe\Domain\Model\Credential;
use Netresearch\NrPasskeysBe\Service\RateLimiterService;
use Netresearch\NrPasskeysBe\Service\WebAuthnService;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use TYPO3\CMS\Backend\Security\SudoMode\PasswordVerification;
use TYPO3\CMS\Core\Authentication\BackendUserAuthentication;
use TYPO3\CMS\Core\Cache\Backend\TransientMemoryBackend;
use TYPO3\CMS\Core\Cache\CacheManager;
use TYPO3\CMS\Core\Crypto\PasswordHashing\PasswordHashFactory;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\Utility\GeneralUtility;
use TYPO3\TestingFramework\Core\Functional\FunctionalTestCase;
use Webauthn\CredentialRecord;

use function json_encode;
use function time;

/**
 * The core confirms sudo mode with a password by running the backend
 * authentication chain with the status "sudo-mode". A passkey credential in
 * that field must not confirm it: the login ceremony does not require user
 * verification, and the passkey button has a ceremony of its own. The same
 * holds for any other status than "login".
 */
#[CoversClass(PasskeyAuthenticationService::class)]
final class SudoModePasswordConfirmationTest extends FunctionalTestCase
{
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

    private BackendUserAuthentication $backendUser;

    protected function setUp(): void
    {
        parent::setUp();
        $this->importCSVDataSet(__DIR__ . '/../../Fixtures/be_users.csv');
        $hash = $this
            ->get(PasswordHashFactory::class)
            ->getDefaultHashInstance('BE')
            ->getHashedPassword('password5');
        $this
            ->get(ConnectionPool::class)
            ->getConnectionForTable('be_users')
            ->update(
                'be_users',
                ['password' => $hash],
                ['uid' => 5],
            );
        $this->backendUser = $this->setUpBackendUser(5);
    }

    protected function tearDown(): void
    {
        GeneralUtility::purgeInstances();
        unset($GLOBALS['BE_USER']);
        parent::tearDown();
    }

    private function confirm(string $password): bool
    {
        return (new PasswordVerification($this->get(PasswordHashFactory::class)))->verifyBackendUserPassword(
            $password,
            $this->backendUser,
        );
    }

    #[Test]
    public function thePasswordConfirmsSudoMode(): void
    {
        self::assertTrue($this->confirm('password5'));
        self::assertFalse($this->confirm('wrong'));
    }

    #[Test]
    public function aPasswordThatLooksLikeJsonStillConfirmsSudoMode(): void
    {
        $this
            ->get(ConnectionPool::class)
            ->getConnectionForTable('be_users')
            ->update(
                'be_users',
                [
                    'password' => $this
                        ->get(PasswordHashFactory::class)
                        ->getDefaultHashInstance('BE')
                        ->getHashedPassword('{not-json'),
                ],
                ['uid' => 5],
            );
        $this->backendUser = $this->setUpBackendUser(5);

        self::assertTrue($this->confirm('{not-json'));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function passwordsShapedLikePasskeyCredentials(): iterable
    {
        yield 'passkey type' => ['{"_type":"passkey"}'];

        yield 'passkey_token type' => ['{"_type":"passkey_token"}'];

        yield 'passkey_token with a token' => ['{"_type":"passkey_token","token":"sudo-test"}'];
    }

    #[Test]
    #[DataProvider('passwordsShapedLikePasskeyCredentials')]
    public function aPasswordShapedLikeAPasskeyCredentialStillConfirmsSudoMode(string $password): void
    {
        $this
            ->get(ConnectionPool::class)
            ->getConnectionForTable('be_users')
            ->update(
                'be_users',
                [
                    'password' => $this
                        ->get(PasswordHashFactory::class)
                        ->getDefaultHashInstance('BE')
                        ->getHashedPassword($password),
                ],
                ['uid' => 5],
            );
        $this->backendUser = $this->setUpBackendUser(5);

        self::assertTrue($this->confirm($password));
        self::assertFalse($this->confirm('password5'));
    }

    #[Test]
    public function aPasskeyLoginTokenDoesNotConfirmSudoMode(): void
    {
        $this
            ->get(CacheManager::class)
            ->getCache('nr_passkeys_be_nonce')
            ->set(
                'passkey_login_sudo-test',
                json_encode(['uid' => 5, 'expiresAt' => time() + 60, 'userVerified' => false], JSON_THROW_ON_ERROR),
            );

        self::assertFalse(
            $this->confirm(json_encode(['_type' => 'passkey_token', 'token' => 'sudo-test'], JSON_THROW_ON_ERROR)),
        );
    }

    #[Test]
    public function aPasskeyAssertionDoesNotConfirmSudoMode(): void
    {
        $verified = new VerifiedAssertion(
            credential: new Credential(uid: 10, beUser: 5, label: 'Functional Test Key'),
            source: $this->createStub(CredentialRecord::class),
            userVerified: false,
        );
        $webAuthnService = $this->createMock(WebAuthnService::class);
        $webAuthnService
            ->method('verifyAssertionResponse')
            ->willReturn($verified);
        GeneralUtility::addInstance(WebAuthnService::class, $webAuthnService);
        GeneralUtility::addInstance(RateLimiterService::class, $this->createMock(RateLimiterService::class));

        self::assertFalse(
            $this->confirm(
                json_encode(
                    [
                        '_type'          => 'passkey',
                        'assertion'      => ['functional' => 'test-assertion'],
                        'challengeToken' => 'functional-test-token',
                    ],
                    JSON_THROW_ON_ERROR,
                ),
            ),
        );
        self::assertNull($this->backendUser->getSessionData('tx_nrpasskeysbe'));
    }

    #[Test]
    public function aPasskeyAssertionIsRefusedOutsideALogin(): void
    {
        $service        = new PasskeyAuthenticationService();
        $service->pObj  = $this->backendUser;
        $service->login = [
            'status' => 'third-party-reauth',
            'uname'  => '',
            'uident' => json_encode(
                [
                    '_type'          => 'passkey',
                    'assertion'      => ['functional' => 'test-assertion'],
                    'challengeToken' => 'functional-test-token',
                ],
                JSON_THROW_ON_ERROR,
            ),
        ];

        self::assertSame(0, $service->authUser($this->backendUser->user ?? []));
    }

    #[Test]
    public function aPasskeyCredentialCountsOnlyForALogin(): void
    {
        $this
            ->get(CacheManager::class)
            ->getCache('nr_passkeys_be_nonce')
            ->set(
                'passkey_login_other-status',
                json_encode(['uid' => 5, 'expiresAt' => time() + 60, 'userVerified' => false], JSON_THROW_ON_ERROR),
            );
        $uident = json_encode(['_type' => 'passkey_token', 'token' => 'other-status'], JSON_THROW_ON_ERROR);

        foreach (['sudo-mode', 'third-party-reauth'] as $status) {
            $other        = new PasskeyAuthenticationService();
            $other->pObj  = $this->backendUser;
            $other->login = ['status' => $status, 'uname' => '', 'uident' => $uident];
            self::assertSame(0, $other->authUser($this->backendUser->user ?? []), $status);
        }

        $login        = new PasskeyAuthenticationService();
        $login->pObj  = $this->backendUser;
        $login->login = ['status' => 'login', 'uname' => '', 'uident' => $uident];
        self::assertSame(200, $login->authUser($this->backendUser->user ?? []));
    }
}
