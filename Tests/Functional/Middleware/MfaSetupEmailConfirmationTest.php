<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Tests\Functional\Middleware;

use Netresearch\NrPasskeysBe\Middleware\MfaSetupEmailConfirmation;
use Netresearch\NrPasskeysBe\Service\EmailConfirmationService;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;
use TYPO3\CMS\Backend\Routing\Route;
use TYPO3\CMS\Core\Authentication\BackendUserAuthentication;
use TYPO3\CMS\Core\Cache\Backend\NullBackend;
use TYPO3\CMS\Core\Cache\Backend\TransientMemoryBackend;
use TYPO3\CMS\Core\Http\HtmlResponse;
use TYPO3\CMS\Core\Http\NormalizedParams;
use TYPO3\CMS\Core\Http\ServerRequest;
use TYPO3\TestingFramework\Core\Functional\FunctionalTestCase;

use function parse_str;
use function parse_url;
use function preg_match;
use function quoted_printable_decode;
use function stream_get_contents;
use function stream_get_meta_data;
use function tmpfile;

use const PHP_URL_QUERY;

/**
 * The email confirmation in front of every request that adds a second factor,
 * run through the middleware as the backend stack calls it. The handler that
 * stands for the core controller records whether a request reached it.
 */
#[CoversClass(MfaSetupEmailConfirmation::class)]
#[CoversClass(EmailConfirmationService::class)]
final class MfaSetupEmailConfirmationTest extends FunctionalTestCase
{
    private const BASE = 'https://typo3-testing.local/typo3/';

    private const USER_UID = 1;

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

    private bool $reachedCore = false;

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
        $this->setEmail(self::USER_UID, 'owner@example.test');
        $this->setUpBackendUser(self::USER_UID);
    }

    #[Test]
    public function middlewareSitsBehindTheCoreAuthenticationInTheBackendStack(): void
    {
        $order = array_keys($this->get('backend.middlewares')->getArrayCopy());

        // The resolved stack is reversed: the dispatcher runs the last entry first.
        self::assertLessThan(
            array_search('typo3/cms-backend/authentication', $order, true),
            array_search('netresearch/nr-passkeys-be/mfa-setup-email-confirmation', $order, true),
        );
    }

    #[Test]
    public function setupOfAnyProviderShowsTheConfirmationPageInsteadOfTheSetup(): void
    {
        foreach (['setup_mfa' => '', 'mfa' => '&action=setup'] as $route => $action) {
            $this->reachedCore = false;
            $response          = $this->handle('GET', $route, 'identifier=totp' . $action);

            self::assertFalse($this->reachedCore, $route);
            self::assertSame(200, $response->getStatusCode(), $route);
            self::assertStringContainsString('name="nr_passkeys_be_email_step" value="send"', (string) $response->getBody(), $route);
        }
    }

    #[Test]
    public function activationRedirectsToTheSetupOfTheSameProviderWithoutReachingTheCore(): void
    {
        // On the core route "mfa" action and identifier may come from the body alone.
        $cases = [
            ['setup_mfa', 'action=activate', ['identifier' => 'passkey'], 'identifier=passkey'],
            ['mfa', '', ['action' => 'activate', 'identifier' => 'totp'], 'action=setup'],
            ['mfa', 'action=activate&identifier=totp', ['identifier' => 'passkey'], 'identifier=totp'],
        ];

        foreach ($cases as [$route, $query, $body, $expected]) {
            $this->reachedCore = false;
            $response          = $this->handle('POST', $route, $query, $body);

            self::assertFalse($this->reachedCore, $route . ' ' . $query);
            self::assertSame(303, $response->getStatusCode(), $route . ' ' . $query);
            self::assertStringContainsString($expected, $response->getHeaderLine('Location'), $route . ' ' . $query);
        }
    }

    #[Test]
    public function requestsThatAddNoFactorPassUntouched(): void
    {
        $cases = [
            ['setup_mfa', ''],
            ['setup_mfa', 'action=cancel'],
            ['mfa', ''],
            ['mfa', 'action=overview'],
            ['mfa', 'action=setup'],
            ['mfa', 'action=deactivate&identifier=totp'],
            ['mfa', 'action=save&identifier=totp'],
            ['ajax_mfa', 'action=deactivate'],
            ['ajax_passkeys_manage_list', ''],
        ];

        foreach ($cases as [$route, $query]) {
            $this->reachedCore = false;
            $this->handle('GET', $route, $query);

            self::assertTrue($this->reachedCore, $route . ' ' . $query);
        }
    }

    #[Test]
    public function passkeyRegistrationRoutesAnswer403UntilTheAddressIsConfirmed(): void
    {
        foreach (['ajax_passkeys_manage_registration_options', 'ajax_passkeys_manage_registration_verify'] as $route) {
            $this->reachedCore = false;
            $response          = $this->handle('POST', $route, '');

            self::assertFalse($this->reachedCore, $route);
            self::assertSame(403, $response->getStatusCode(), $route);
            self::assertSame(['error' => 'Confirm your email address first.', 'emailConfirmationRequired' => true], json_decode((string) $response->getBody(), true), $route);
        }
    }

    #[Test]
    public function aCorrectCodeOpensEveryGatedRequestForTheSessionOnly(): void
    {
        $this->sendCodeThroughThePage();

        $verify = $this->handle('POST', 'setup_mfa', 'identifier=totp', $this->verifyBody($this->mailedCode()));

        self::assertSame(303, $verify->getStatusCode());
        self::assertStringContainsString('identifier=totp', $verify->getHeaderLine('Location'));

        foreach ([['POST', 'setup_mfa', 'action=activate', ['identifier' => 'totp']], ['GET', 'mfa', 'action=setup&identifier=totp', []], ['POST', 'ajax_passkeys_manage_registration_options', '', []]] as [$method, $route, $query, $body]) {
            $this->reachedCore = false;
            $this->handle($method, $route, $query, $body);

            self::assertTrue($this->reachedCore, $route);
        }
    }

    #[Test]
    public function aWrongCodeIsNamedAndTheFifthWrongEntryVoidsTheCode(): void
    {
        $this->sendCodeThroughThePage();
        $code  = $this->mailedCode();
        $wrong = $code === '000000' ? '111111' : '000000';

        $first = $this->handle('POST', 'setup_mfa', 'identifier=totp', $this->verifyBody($wrong));
        self::assertStringContainsString('The code is not correct.', (string) $first->getBody());
        self::assertFalse($this->reachedCore);

        for ($i = 0; $i < 4; ++$i) {
            $last = $this->handle('POST', 'setup_mfa', 'identifier=totp', $this->verifyBody($wrong));
        }

        self::assertStringContainsString('Too many wrong entries', (string) $last->getBody());

        // The right code is refused now that the code is void.
        $after = $this->handle('POST', 'setup_mfa', 'identifier=totp', $this->verifyBody($code));
        self::assertSame(200, $after->getStatusCode());
        self::assertFalse($this->reachedCore);
    }

    #[Test]
    public function aSecondMailWithinAMinuteIsRefusedAndNamesTheWait(): void
    {
        $this->sendCodeThroughThePage();
        $first = $this->mailbox();

        $response = $this->handle('POST', 'setup_mfa', 'identifier=totp', $this->sendBody());

        self::assertMatchesRegularExpression('/Wait \d+ seconds/', (string) $response->getBody());
        self::assertSame($first, $this->mailbox());
    }

    #[Test]
    public function theCodeGoesToTheAddressTheAccountHasWhenTheMailIsSent(): void
    {
        $this->setEmail(self::USER_UID, 'moved@example.test');

        $this->sendCodeThroughThePage();

        $mail = $this->mailbox();
        self::assertStringContainsString('To: moved@example.test', $mail);
        self::assertStringNotContainsString('owner@example.test', $mail);
        self::assertStringContainsString('Example backend', quoted_printable_decode($mail));
        self::assertStringNotContainsString('http', quoted_printable_decode($mail), 'The mail contains no link.');
    }

    #[Test]
    public function withoutAValidAddressNoMailIsSentAndTheUserIsTold(): void
    {
        foreach (['', 'not-an-address'] as $address) {
            $this->setEmail(self::USER_UID, $address);

            $response = $this->handle('POST', 'setup_mfa', 'identifier=totp', $this->sendBody());

            self::assertStringContainsString('has no valid email address', (string) $response->getBody());
            self::assertSame('', $this->mailbox());
            self::assertFalse($this->reachedCore);
        }
    }

    #[Test]
    public function aMailThatCannotBeSentFailsClosedWithAMessage(): void
    {
        $GLOBALS['TYPO3_CONF_VARS']['MAIL']['transport'] = 'no-such-transport';

        $response = $this->handle('POST', 'setup_mfa', 'identifier=totp', $this->sendBody());

        self::assertStringContainsString('could not be sent', (string) $response->getBody());
        self::assertFalse($this->reachedCore);
        $this->handle('POST', 'setup_mfa', 'identifier=totp', $this->verifyBody('123456'));
        self::assertFalse($this->reachedCore);
    }

    #[Test]
    public function aPostWithoutTheSessionNonceDoesNothing(): void
    {
        $this->handle('GET', 'setup_mfa', 'identifier=totp');

        $response = $this->handle('POST', 'setup_mfa', 'identifier=totp', ['nr_passkeys_be_email_step' => 'send', 'nr_passkeys_be_email_nonce' => 'forged']);

        self::assertSame('', $this->mailbox());
        self::assertSame(200, $response->getStatusCode());
    }

    #[Test]
    public function aCodeOfAnotherUserIsNotAccepted(): void
    {
        $this->sendCodeThroughThePage();
        $code = $this->mailedCode();
        $this->setUpBackendUser(2);
        $this->setEmail(2, 'other@example.test');

        $this->handle('GET', 'setup_mfa', 'identifier=totp');
        $this->handle('POST', 'setup_mfa', 'identifier=totp', $this->verifyBody($code));

        self::assertFalse($this->reachedCore);
        self::assertFalse($this->get(EmailConfirmationService::class)->isConfirmed($this->user()));
    }

    /**
     * @param array<string, string> $body
     */
    private function handle(string $method, string $routeIdentifier, string $query, array $body = []): ResponseInterface
    {
        $request = new ServerRequest(self::BASE . 'setup/mfa' . ($query === '' ? '' : '?' . $query), $method, 'php://input', [], ['REMOTE_ADDR' => '127.0.0.1', 'HTTP_HOST' => 'typo3-testing.local', 'REQUEST_URI' => '/typo3/setup/mfa?' . $query]);
        parse_str($query, $queryParams);
        $request = $request
            ->withQueryParams($queryParams)
            ->withParsedBody($method === 'POST' ? $body : null)
            ->withAttribute('route', (new Route('/' . $routeIdentifier, []))->setOption('_identifier', $routeIdentifier))
            ->withAttribute('normalizedParams', NormalizedParams::createFromRequest($request));
        $middleware = $this->get(MfaSetupEmailConfirmation::class);

        return $middleware->process($request, new class($this) implements RequestHandlerInterface {
            public function __construct(private readonly MfaSetupEmailConfirmationTest $test) {}

            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                $this->test->coreReached();

                return new HtmlResponse('core');
            }
        });
    }

    public function coreReached(): void
    {
        $this->reachedCore = true;
    }

    private function user(): BackendUserAuthentication
    {
        $user = $GLOBALS['BE_USER'];
        self::assertInstanceOf(BackendUserAuthentication::class, $user);

        return $user;
    }

    /**
     * @return array<string, string>
     */
    private function sendBody(): array
    {
        return ['nr_passkeys_be_email_step' => 'send', 'nr_passkeys_be_email_nonce' => $this->nonce()];
    }

    /**
     * @return array<string, string>
     */
    private function verifyBody(string $code): array
    {
        return ['nr_passkeys_be_email_step' => 'verify', 'nr_passkeys_be_email_nonce' => $this->nonce(), 'nr_passkeys_be_email_code' => $code];
    }

    /** The nonce the page of the session carries in its forms. */
    private function nonce(): string
    {
        $page = (string) $this->handle('GET', 'setup_mfa', 'identifier=totp')->getBody();
        self::assertSame(1, preg_match('/name="nr_passkeys_be_email_nonce" value="([0-9a-f]+)"/', $page, $match), $page);

        return $match[1];
    }

    private function sendCodeThroughThePage(): void
    {
        $response = $this->handle('POST', 'setup_mfa', 'identifier=totp', $this->sendBody());
        self::assertSame(200, $response->getStatusCode());
        self::assertStringContainsString('name="nr_passkeys_be_email_step" value="verify"', (string) $response->getBody());
    }

    private function mailedCode(): string
    {
        self::assertSame(1, preg_match('/(?<!\d)(\d{6})(?!\d)/', quoted_printable_decode($this->mailbox()), $match));

        return $match[1];
    }

    private function mailbox(): string
    {
        rewind($this->mailbox);
        $content = stream_get_contents($this->mailbox);
        self::assertIsString($content);

        return $content;
    }

    private function setEmail(int $uid, string $address): void
    {
        $this->getConnectionPool()->getConnectionForTable('be_users')->update('be_users', ['email' => $address], ['uid' => $uid]);
    }
}
