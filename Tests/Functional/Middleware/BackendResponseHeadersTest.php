<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Tests\Functional\Middleware;

use Netresearch\NrPasskeysBe\Middleware\MfaSetupEmailConfirmation;
use Netresearch\NrPasskeysBe\Middleware\PasskeySetupInterstitial;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use Psr\Http\Message\ResponseInterface;
use TYPO3\CMS\Backend\Http\Application;
use TYPO3\CMS\Backend\Routing\UriBuilder;
use TYPO3\CMS\Core\Http\ServerRequest;
use TYPO3\CMS\Core\Information\Typo3Version;
use TYPO3\TestingFramework\Core\Functional\FunctionalTestCase;

use function parse_str;
use function parse_url;

/**
 * Security headers of backend responses, measured on requests through the
 * whole backend middleware stack. A middleware of this extension that is
 * anchored in front of a core middleware can move that one, or its own page,
 * out of the middlewares that add the headers.
 */
#[CoversClass(MfaSetupEmailConfirmation::class)]
#[CoversClass(PasskeySetupInterstitial::class)]
final class BackendResponseHeadersTest extends FunctionalTestCase
{
    private const HOST = 'example.test';

    protected array $coreExtensionsToLoad = ['setup'];

    protected array $testExtensionsToLoad = ['netresearch/nr-passkeys-be'];

    protected array $configurationToUseInTestInstance = ['EXTENSIONS' => ['nr_passkeys_be' => ['mfaSetupEmailConfirmation' => '1']]];

    protected function setUp(): void
    {
        parent::setUp();
        $this->importCSVDataSet(__DIR__ . '/../../Fixtures/be_users.csv');
        $this
            ->getConnectionPool()
            ->getConnectionForTable('be_users')
            ->update(
                'be_users',
                ['admin' => 1, 'email' => 'owner@example.test'],
                ['uid' => 1],
            );
    }

    /**
     * The other headers are not checked here: TYPO3 14 adds them behind the
     * Sudo Mode, with and without this extension.
     */
    #[Test]
    public function answerOfTheSudoModeCarriesTheContentSecurityPolicy(): void
    {
        $response = $this->request('ajax_passkeys_manage_rename', 'POST');

        self::assertSame(422, $response->getStatusCode());
        self::assertStringContainsString('sudoModeInitialization', (string) $response->getBody());
        self::assertContentSecurityPolicy($response);
    }

    #[Test]
    public function passkeySetupPageCarriesTheSecurityHeaders(): void
    {
        $this->importCSVDataSet(__DIR__ . '/../../Fixtures/be_groups.csv');

        $response = $this->request('web_layout', 'GET');

        self::assertSame(200, $response->getStatusCode());
        self::assertStringContainsString('interstitial-container', (string) $response->getBody());
        self::assertSecurityHeaders($response);
    }

    #[Test]
    public function emailConfirmationPageCarriesTheSecurityHeaders(): void
    {
        $response = $this->request('mfa', 'GET', ['action' => 'setup', 'identifier' => 'totp']);

        self::assertSame(200, $response->getStatusCode());
        self::assertStringContainsString('nr_passkeys_be_email_step', (string) $response->getBody());
        self::assertSecurityHeaders($response);
    }

    private static function assertContentSecurityPolicy(ResponseInterface $response): void
    {
        self::assertStringContainsString("default-src 'self'", $response->getHeaderLine('Content-Security-Policy'));
    }

    private static function assertSecurityHeaders(ResponseInterface $response): void
    {
        self::assertContentSecurityPolicy($response);
        self::assertSame('SAMEORIGIN', $response->getHeaderLine('X-Frame-Options'));
        self::assertSame('nosniff', $response->getHeaderLine('X-Content-Type-Options'));
        self::assertSame('strict-origin-when-cross-origin', $response->getHeaderLine('Referrer-Policy'));
    }

    /**
     * @param array<string, string> $parameters
     */
    private function request(string $route, string $method, array $parameters = []): ResponseInterface
    {
        $user = $this->setUpBackendUser(1);

        // TYPO3 12 saves the secret of the route tokens only at the end of a request.
        $user->setAndSaveSessionData('formProtectionSessionToken', 'secret-of-the-route-tokens');
        $url = (string) $this
            ->get(UriBuilder::class)
            ->buildUriFromRoute($route, $parameters);
        parse_str((string) parse_url($url, PHP_URL_QUERY), $query);
        $cookie = $user
            ->getSession()
            ->getJwt();

        // TYPO3 12 has an entry script of its own for the backend.
        $script = '/index.php';

        if ((new Typo3Version())->getMajorVersion() < 13) {
            $script = '/typo3/index.php';
        }

        // The stack has to authenticate the request itself, by its cookie.
        unset($GLOBALS['BE_USER']);

        return $this
            ->get(Application::class)
            ->handle(
                (new ServerRequest(
                    'https://' . self::HOST . $url,
                    $method,
                    'php://input',
                    ['host' => self::HOST],
                    [
                        'HTTP_HOST'      => self::HOST,
                        'HTTPS'          => 'on',
                        'REMOTE_ADDR'    => '127.0.0.1',
                        'REQUEST_METHOD' => $method,
                        'REQUEST_URI'    => $url,
                        'SCRIPT_NAME'    => $script,
                    ],
                ))
                    ->withQueryParams($query)
                    ->withCookieParams(['be_typo_user' => $cookie]),
            );
    }
}
