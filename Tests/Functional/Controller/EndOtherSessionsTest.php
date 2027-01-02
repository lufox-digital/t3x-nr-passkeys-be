<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Tests\Functional\Controller;

use Closure;
use Netresearch\NrPasskeysBe\Controller\AdminController;
use Netresearch\NrPasskeysBe\Controller\ManagementController;
use Netresearch\NrPasskeysBe\Service\UserSessionService;
use Netresearch\NrPasskeysBe\Tests\Functional\Controller\Fixtures\FailingSessionBackend;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;
use TYPO3\CMS\Backend\Controller\SwitchUserController;
use TYPO3\CMS\Backend\Middleware\BackendUserAuthenticator;
use TYPO3\CMS\Backend\Routing\Router;
use TYPO3\CMS\Core\Cache\Backend\NullBackend;
use TYPO3\CMS\Core\Core\SystemEnvironmentBuilder;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\Http\NormalizedParams;
use TYPO3\CMS\Core\Http\Response;
use TYPO3\CMS\Core\Http\ServerRequest;
use TYPO3\CMS\Core\Session\UserSessionManager;
use TYPO3\TestingFramework\Core\Functional\FunctionalTestCase;

use function json_decode;
use function preg_match;

/**
 * Removing or revoking a passkey ends the sessions of its owner. Every request
 * goes through the core authenticator with the cookie a browser would send, so
 * a session counts as ended when the core no longer lets it through.
 */
#[CoversClass(UserSessionService::class)]
#[CoversClass(AdminController::class)]
#[CoversClass(ManagementController::class)]
final class EndOtherSessionsTest extends FunctionalTestCase
{
    private const OWNER = 1;

    private const OTHER_USER = 2;

    private const ADMIN = 5;

    private const OTHER_ADMIN = 42;

    protected array $coreExtensionsToLoad = ['setup'];

    protected array $testExtensionsToLoad = ['netresearch/nr-passkeys-be'];

    protected array $configurationToUseInTestInstance = [
        'SYS' => [
            'session' => ['BE' => ['backend' => FailingSessionBackend::class]],
            'caching' => [
                'cacheConfigurations' => [
                    'nr_passkeys_be_nonce'     => ['backend' => NullBackend::class],
                    'nr_passkeys_be_ratelimit' => ['backend' => NullBackend::class],
                ],
            ],
        ],
    ];

    protected function setUp(): void
    {
        parent::setUp();
        $this->importCSVDataSet(__DIR__ . '/../../Fixtures/be_users.csv');
        $this->importCSVDataSet(__DIR__ . '/../../Fixtures/be_groups.csv');
        $this->importCSVDataSet(__DIR__ . '/../Repository/Fixtures/tx_nrpasskeysbe_credential.csv');
    }

    protected function tearDown(): void
    {
        FailingSessionBackend::$workingCalls    = PHP_INT_MAX;
        FailingSessionBackend::$removesSessions = true;
        unset($GLOBALS['BE_USER'], $GLOBALS['TYPO3_REQUEST']);
        parent::tearDown();
    }

    /**
     * @return iterable<string, array{string, array<string, int>}>
     */
    public static function administratorActions(): iterable
    {
        yield 'revoke one passkey' => ['removeAction', ['credentialUid' => 1]];

        yield 'revoke all passkeys' => ['revokeAllAction', []];
    }

    /**
     * @param array<string, int> $body
     */
    #[Test]
    #[DataProvider('administratorActions')]
    public function anAdministratorEndsAllSessionsOfTheOwnerAndNoOther(string $action, array $body): void
    {
        $first     = $this->openSession(self::OWNER);
        $second    = $this->openSession(self::OWNER);
        $otherUser = $this->openSession(self::OTHER_USER);
        $admin     = $this->openSession(self::ADMIN);

        $response = $this->administrate($admin, $action, ['beUserUid' => self::OWNER] + $body);

        self::assertSame(true, $this->decode($response)['sessionsEnded'] ?? null);
        self::assertFalse($this->isLoggedIn($first));
        self::assertFalse($this->isLoggedIn($second));
        self::assertTrue($this->isLoggedIn($otherUser));

        // The administrator works on with the cookie of before.
        self::assertTrue($this->isLoggedIn($admin));
    }

    /**
     * @param array<string, int> $body
     */
    #[Test]
    #[DataProvider('administratorActions')]
    public function anAdministratorWhoActsOnTheOwnAccountStaysLoggedIn(string $action, array $body): void
    {
        $this->giveThePasskeysTo(self::ADMIN);
        $here      = $this->openSession(self::ADMIN);
        $elsewhere = $this->openSession(self::ADMIN);

        $response = $this->administrate($here, $action, ['beUserUid' => self::ADMIN] + $body);

        self::assertSame(true, $this->decode($response)['sessionsEnded'] ?? null);
        self::assertFalse($this->isLoggedIn($elsewhere));
        $this->assertWorksOnWithANewSessionId($here, $response);
    }

    #[Test]
    public function removingAnOwnPasskeyEndsTheOtherSessionsAndKeepsThisOne(): void
    {
        $here      = $this->openSession(self::OWNER);
        $elsewhere = $this->openSession(self::OWNER);
        $otherUser = $this->openSession(self::OTHER_USER);

        $response = $this->removeOwnPasskey($here);

        self::assertSame(['status' => 'ok', 'sessionsEnded' => true], $this->decode($response));
        self::assertFalse($this->isLoggedIn($elsewhere));
        self::assertTrue($this->isLoggedIn($otherUser));
        $this->assertWorksOnWithANewSessionId($here, $response);
    }

    #[Test]
    public function aRefusedRemovalEndsNoSession(): void
    {
        $here      = $this->openSession(self::OWNER);
        $elsewhere = $this->openSession(self::OWNER);

        // Passkey 5 belongs to another user.
        $response = $this->removeOwnPasskey($here, 5);

        self::assertSame(404, $response->getStatusCode());
        self::assertTrue($this->isLoggedIn($here));
        self::assertTrue($this->isLoggedIn($elsewhere));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function actionsOnPasskeyOne(): iterable
    {
        yield 'removed by the owner' => ['own'];

        yield 'revoked by an administrator' => ['removeAction'];

        yield 'all revoked by an administrator' => ['revokeAllAction'];
    }

    #[Test]
    #[DataProvider('actionsOnPasskeyOne')]
    public function aFailingSessionBackendKeepsTheRevocationAndIsReported(string $action): void
    {
        $owner                               = $this->openSession(self::OWNER);
        $admin                               = $this->openSession(self::ADMIN);
        FailingSessionBackend::$workingCalls = 0;

        $response = $action === 'own' ? $this->removeOwnPasskey($owner) : $this->administrate($admin, $action, ['beUserUid' => self::OWNER, 'credentialUid' => 1]);

        self::assertSame(200, $response->getStatusCode());
        self::assertSame('ok', $this->decode($response)['status'] ?? null);
        self::assertSame(false, $this->decode($response)['sessionsEnded'] ?? null);
        self::assertSame(0, $this->activePasskeysWithUid(1));
    }

    #[Test]
    #[DataProvider('actionsOnPasskeyOne')]
    public function sessionsThatAreStillOpenAreReported(string $action): void
    {
        $owner     = $this->openSession(self::OWNER);
        $elsewhere = $this->openSession(self::OWNER);
        $admin     = $this->openSession(self::ADMIN);

        FailingSessionBackend::$removesSessions = false;

        $response = $action === 'own' ? $this->removeOwnPasskey($owner) : $this->administrate($admin, $action, ['beUserUid' => self::OWNER, 'credentialUid' => 1]);

        self::assertSame('ok', $this->decode($response)['status'] ?? null);
        self::assertSame(false, $this->decode($response)['sessionsEnded'] ?? null);
        self::assertSame(0, $this->activePasskeysWithUid(1));
        self::assertTrue($this->isLoggedIn($elsewhere));
    }

    #[Test]
    public function aSessionInSwitchUserModeThatIsStillOpenIsReported(): void
    {
        $this->giveThePasskeysTo(self::OTHER_ADMIN);
        $admin = $this->openSession(self::ADMIN);
        $this->switchUser($this->openSession(self::OTHER_ADMIN), self::OTHER_USER);
        FailingSessionBackend::$removesSessions = false;

        $response = $this->administrate($admin, 'revokeAllAction', ['beUserUid' => self::OTHER_ADMIN]);

        self::assertSame(false, $this->decode($response)['sessionsEnded'] ?? null);
    }

    #[Test]
    public function theSessionOfAnAdministratorInSwitchUserModeEndsToo(): void
    {
        $this->giveThePasskeysTo(self::OTHER_ADMIN);
        $admin         = $this->openSession(self::ADMIN);
        $switched      = $this->switchUser($this->openSession(self::OTHER_ADMIN), self::OTHER_USER);
        $otherSwitched = $this->switchUser($this->openSession(self::ADMIN), self::OTHER_USER);
        $target        = $this->openSession(self::OTHER_USER);

        $response = $this->administrate($admin, 'revokeAllAction', ['beUserUid' => self::OTHER_ADMIN]);

        self::assertSame(true, $this->decode($response)['sessionsEnded'] ?? null);
        self::assertFalse($this->isLoggedIn($switched));

        // The session of another administrator who switched to the same user,
        // and the session of that user.
        self::assertTrue($this->isLoggedIn($otherSwitched));
        self::assertTrue($this->isLoggedIn($target));
    }

    #[Test]
    public function theActingPersonInSwitchUserModeStaysLoggedIn(): void
    {
        $this->giveThePasskeysTo(self::ADMIN);
        $here      = $this->switchUser($this->openSession(self::ADMIN), self::OTHER_ADMIN);
        $elsewhere = $this->switchUser($this->openSession(self::ADMIN), self::OTHER_USER);

        $response = $this->administrate($here, 'revokeAllAction', ['beUserUid' => self::ADMIN]);

        self::assertSame(true, $this->decode($response)['sessionsEnded'] ?? null);
        self::assertFalse($this->isLoggedIn($elsewhere));
        self::assertTrue($this->isLoggedIn($here));
    }

    #[Test]
    public function aSessionWithUnreadableDataIsLeftAlone(): void
    {
        $admin = $this->openSession(self::ADMIN);
        $this->openSession(self::OTHER_USER);
        $sessions = $this
            ->get(ConnectionPool::class)
            ->getConnectionForTable('be_sessions');
        $sessions->update('be_sessions', ['ses_data' => 'a:1:{broken'], ['ses_userid' => self::OTHER_USER]);

        $response = $this->administrate($admin, 'revokeAllAction', ['beUserUid' => self::OWNER]);

        self::assertSame(true, $this->decode($response)['sessionsEnded'] ?? null);
        self::assertSame(1, $sessions->count('*', 'be_sessions', ['ses_userid' => self::OTHER_USER]));
    }

    #[Test]
    public function aFailureAfterTheFirstPassOverTheSessionsIsReported(): void
    {
        $admin                               = $this->openSession(self::ADMIN);
        FailingSessionBackend::$workingCalls = 1;

        $response = $this->administrate($admin, 'revokeAllAction', ['beUserUid' => self::OWNER]);

        self::assertSame(false, $this->decode($response)['sessionsEnded'] ?? null);
    }

    private function giveThePasskeysTo(int $userUid): void
    {
        $this
            ->get(ConnectionPool::class)
            ->getConnectionForTable('tx_nrpasskeysbe_credential')
            ->update(
                'tx_nrpasskeysbe_credential',
                ['be_user' => $userUid],
                ['be_user' => self::OWNER],
            );
    }

    /**
     * @return string the cookie of the session in switch-user mode
     */
    private function switchUser(string $cookie, int $targetUid): string
    {
        $response = $this->request(
            $cookie,
            fn (
                ServerRequestInterface $request,
            ): ResponseInterface => $this
                ->get(SwitchUserController::class)
                ->switchUserAction(
                    $request->withParsedBody(['targetUser' => $targetUid]),
                ),
        );
        self::assertSame(true, $this->decode($response)['success'] ?? null);

        return $this->cookieOf($response);
    }

    /**
     * @return string the value of the session cookie
     */
    private function openSession(int $userUid): string
    {
        $manager = UserSessionManager::create('BE');

        return $manager
            ->elevateToFixatedUserSession($manager->createAnonymousSession(), $userUid)
            ->getJwt();
    }

    private function isLoggedIn(string $cookie): bool
    {
        $reached = false;
        $this->request(
            $cookie,
            static function () use (&$reached): ResponseInterface {
                $reached = true;

                return new Response();
            },
        );

        return $reached;
    }

    /**
     * @param array<string, int> $body
     */
    private function administrate(string $cookie, string $action, array $body): ResponseInterface
    {
        return $this->request(
            $cookie,
            fn (
                ServerRequestInterface $request,
            ): ResponseInterface => $this->get(AdminController::class)->{$action}($request->withParsedBody($body)),
        );
    }

    private function removeOwnPasskey(string $cookie, int $credentialUid = 1): ResponseInterface
    {
        return $this->request(
            $cookie,
            fn (
                ServerRequestInterface $request,
            ): ResponseInterface => $this
                ->get(ManagementController::class)
                ->removeAction($request->withParsedBody(['uid' => $credentialUid])),
        );
    }

    /**
     * @param Closure(ServerRequestInterface): ResponseInterface $action
     */
    private function request(string $cookie, Closure $action): ResponseInterface
    {
        unset($GLOBALS['BE_USER']);
        $request = (new ServerRequest('https://example.test/typo3/main', 'POST'))
            ->withCookieParams(['be_typo_user' => $cookie])
            ->withAttribute('applicationType', SystemEnvironmentBuilder::REQUESTTYPE_BE)
            ->withAttribute(
                'route',
                $this
                    ->get(Router::class)
                    ->match('/main'),
            );
        $request                  = $request->withAttribute('normalizedParams', NormalizedParams::createFromRequest($request));
        $GLOBALS['TYPO3_REQUEST'] = $request;

        return $this
            ->get(BackendUserAuthenticator::class)
            ->process(
                $request,
                new class ($action) implements RequestHandlerInterface {
                    /**
                     * @param Closure(ServerRequestInterface): ResponseInterface $action
                     */
                    public function __construct(private readonly Closure $action) {}

                    public function handle(ServerRequestInterface $request): ResponseInterface
                    {
                        return ($this->action)($request);
                    }
                },
            );
    }

    private function assertWorksOnWithANewSessionId(string $oldCookie, ResponseInterface $response): void
    {
        $newCookie = $this->cookieOf($response);
        self::assertNotSame($oldCookie, $newCookie);
        self::assertTrue($this->isLoggedIn($newCookie));
        self::assertFalse($this->isLoggedIn($oldCookie));
    }

    private function cookieOf(ResponseInterface $response): string
    {
        self::assertSame(
            1,
            preg_match('/be_typo_user=([^;]+)/', $response->getHeaderLine('Set-Cookie'), $matches),
            'The response carries no session cookie',
        );

        return $matches[1];
    }

    private function activePasskeysWithUid(int $uid): int
    {
        return $this
            ->get(ConnectionPool::class)
            ->getConnectionForTable('tx_nrpasskeysbe_credential')
            ->count(
                '*',
                'tx_nrpasskeysbe_credential',
                ['uid' => $uid, 'revoked_at' => 0, 'deleted' => 0],
            );
    }

    /**
     * @return array<mixed>
     */
    private function decode(ResponseInterface $response): array
    {
        return (array) json_decode((string) $response->getBody(), true, 16, JSON_THROW_ON_ERROR);
    }
}
