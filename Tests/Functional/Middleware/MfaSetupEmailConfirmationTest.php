<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Tests\Functional\Middleware;

use Netresearch\NrPasskeysBe\Domain\Enum\EmailConfirmationFailure;
use Netresearch\NrPasskeysBe\Middleware\MfaSetupEmailConfirmation;
use Netresearch\NrPasskeysBe\Service\EmailConfirmationException;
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

use function array_key_last;
use function html_entity_decode;
use function json_encode;
use function parse_str;
use function parse_url;
use function preg_match;
use function preg_match_all;
use function quoted_printable_decode;
use function stream_get_contents;
use function stream_get_meta_data;
use function tmpfile;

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

    private const TOTP_QUERY = 'identifier=totp';

    private const SAVE_QUERY = 'action=save';

    private const RECOVERY_SAVE_QUERY = 'action=save&identifier=recovery-codes';

    private const SEND_FORM_FIELD = 'name="nr_passkeys_be_email_step" value="send"';

    private const ZERO_CODE = '000000';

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
        $order = array_keys($this
            ->get('backend.middlewares')
            ->getArrayCopy());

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
            $response          = $this->handle('GET', $route, self::TOTP_QUERY . $action);

            self::assertFalse($this->reachedCore, $route);
            self::assertSame(200, $response->getStatusCode(), $route);
            self::assertStringContainsString(self::SEND_FORM_FIELD, (string) $response->getBody(), $route);
        }
    }

    #[Test]
    public function activationRedirectsToTheSetupOfTheSameProviderWithoutReachingTheCore(): void
    {
        // On the core route "mfa" action and identifier may come from the body alone.
        $cases = [
            ['setup_mfa', 'action=activate', ['identifier' => 'passkey'], 'identifier=passkey'],
            ['mfa', '', ['action' => 'activate', 'identifier' => 'totp'], 'action=setup'],
            ['mfa', 'action=activate&identifier=totp', ['identifier' => 'passkey'], self::TOTP_QUERY],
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
    public function regeneratingRecoveryCodesIsGatedAndLeadsBackToTheEditForm(): void
    {
        $page = $this->handle('POST', 'mfa', self::RECOVERY_SAVE_QUERY, ['regenerateCodes' => '1']);

        self::assertFalse($this->reachedCore);
        self::assertStringContainsString(self::SEND_FORM_FIELD, (string) $page->getBody());

        // Action and identifier may come from the body alone, as on the core route.
        $this->reachedCore = false;
        $this->handle(
            'POST',
            'mfa',
            '',
            ['action' => 'save', 'identifier' => 'recovery-codes', 'regenerateCodes' => '1'],
        );
        self::assertFalse($this->reachedCore);

        $this->sendCodeThroughThePage('mfa', self::RECOVERY_SAVE_QUERY, ['regenerateCodes' => '1']);
        $nonce    = $this->nonce();
        $response = $this->handle(
            'POST',
            'mfa',
            self::RECOVERY_SAVE_QUERY,
            [
                'nr_passkeys_be_email_step'  => 'verify',
                'nr_passkeys_be_email_nonce' => $nonce,
                'nr_passkeys_be_email_code'  => $this->mailedCode(),
            ],
        );

        self::assertSame(303, $response->getStatusCode());
        self::assertStringContainsString('action=edit', $response->getHeaderLine('Location'));
        self::assertStringContainsString('identifier=recovery-codes', $response->getHeaderLine('Location'));
    }

    #[Test]
    public function savingWithoutRegeneratingCodesPassesUntouched(): void
    {
        foreach ([[], ['regenerateCodes' => ''], ['regenerateCodes' => '0'], ['name' => 'Renamed']] as $body) {
            $this->reachedCore = false;
            $this->handle('POST', 'mfa', self::RECOVERY_SAVE_QUERY, $body);

            self::assertTrue($this->reachedCore, (string) json_encode($body));
        }
    }

    #[Test]
    public function unlockingAnyProviderIsGated(): void
    {
        // RecoveryCodesProvider::unlock() generates and shows new codes when its codes are used up.
        foreach (['recovery-codes', 'totp', 'passkey', 'vendor-provider'] as $provider) {
            foreach (['GET', 'POST'] as $method) {
                $this->reachedCore = false;
                $page              = $this->handle($method, 'mfa', 'action=unlock&identifier=' . $provider);

                self::assertFalse($this->reachedCore, $method . ' ' . $provider);
                self::assertStringContainsString(self::SEND_FORM_FIELD, (string) $page->getBody());
            }
        }

        $this->reachedCore = false;
        $this->handle('POST', 'mfa', '', ['action' => 'unlock', 'identifier' => 'recovery-codes']);
        self::assertFalse($this->reachedCore, 'action and identifier from the body');
    }

    #[Test]
    public function aConfirmedUnlockLeadsBackToTheUnlockOfTheProvider(): void
    {
        $this->sendCodeThroughThePage('mfa', 'action=unlock&identifier=recovery-codes');
        $nonce    = $this->nonce();
        $response = $this->handle(
            'POST',
            'mfa',
            'action=unlock&identifier=recovery-codes',
            [
                'nr_passkeys_be_email_step'  => 'verify',
                'nr_passkeys_be_email_nonce' => $nonce,
                'nr_passkeys_be_email_code'  => $this->mailedCode(),
            ],
        );

        self::assertSame(303, $response->getStatusCode());
        parse_str((string) parse_url($response->getHeaderLine('Location'), PHP_URL_QUERY), $location);
        self::assertSame('unlock', $location['action'] ?? null);
        self::assertSame('recovery-codes', $location['identifier'] ?? null);
    }

    #[Test]
    public function savingAProviderOtherThanTheKnownSafeOnesIsGated(): void
    {
        // A provider of another extension may create a credential in update(); an unknown identifier counts as one.
        foreach (['vendor-provider', ''] as $provider) {
            $this->reachedCore = false;
            $page              = $this->handle('POST', 'mfa', 'action=save&identifier=' . $provider, ['name' => 'x']);

            self::assertFalse($this->reachedCore, 'identifier "' . $provider . '"');
            self::assertStringContainsString(self::SEND_FORM_FIELD, (string) $page->getBody());
        }
    }

    #[Test]
    public function savingTotpOrPasskeyPassesUntouched(): void
    {
        // TotpProvider::update() writes only the name of an active provider, PasskeyMfaProvider::update() nothing.
        foreach (['totp', 'passkey'] as $provider) {
            foreach ([[], ['name' => 'Renamed']] as $body) {
                $this->reachedCore = false;
                $this->handle('POST', 'mfa', 'action=save&identifier=' . $provider, $body);

                self::assertTrue($this->reachedCore, $provider . ' ' . json_encode($body));
            }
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
            self::assertSame(
                ['error' => 'Confirm your email address first.', 'emailConfirmationRequired' => true],
                json_decode((string) $response->getBody(), true),
                $route,
            );
        }
    }

    #[Test]
    public function aCorrectCodeOpensEveryGatedRequestForTheSessionOnly(): void
    {
        $this->sendCodeThroughThePage();

        $verify = $this->handle('POST', 'setup_mfa', self::TOTP_QUERY, $this->verifyBody($this->mailedCode()));

        self::assertSame(303, $verify->getStatusCode());
        self::assertStringContainsString(self::TOTP_QUERY, $verify->getHeaderLine('Location'));

        foreach ([
            ['POST', 'setup_mfa', 'action=activate', ['identifier' => 'totp']],
            ['GET', 'mfa', 'action=setup&identifier=totp', []],
            ['POST', 'ajax_passkeys_manage_registration_options', '', []],
        ] as [$method, $route, $query, $body]) {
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
        $wrong = $code === self::ZERO_CODE ? '111111' : self::ZERO_CODE;

        $first = $this->handle('POST', 'setup_mfa', self::TOTP_QUERY, $this->verifyBody($wrong));
        self::assertStringContainsString('The code is not correct.', (string) $first->getBody());
        self::assertFalse($this->reachedCore);

        for ($i = 0; $i < 4; ++$i) {
            $last = $this->handle('POST', 'setup_mfa', self::TOTP_QUERY, $this->verifyBody($wrong));
        }

        self::assertStringContainsString('Too many wrong entries', (string) $last->getBody());

        // The right code is refused now that the code is void.
        $after = $this->handle('POST', 'setup_mfa', self::TOTP_QUERY, $this->verifyBody($code));
        self::assertSame(200, $after->getStatusCode());
        self::assertFalse($this->reachedCore);
    }

    #[Test]
    public function aSecondMailWithinAMinuteIsRefusedAndNamesTheWait(): void
    {
        $this->sendCodeThroughThePage();
        $first = $this->mailbox();

        $response = $this->handle('POST', 'setup_mfa', self::TOTP_QUERY, $this->sendBody());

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

            $response = $this->handle('POST', 'setup_mfa', self::TOTP_QUERY, $this->sendBody());

            self::assertStringContainsString('has no valid email address', (string) $response->getBody());
            self::assertSame('', $this->mailbox());
            self::assertFalse($this->reachedCore);
        }
    }

    #[Test]
    public function aMailThatCannotBeSentFailsClosedWithAMessage(): void
    {
        $GLOBALS['TYPO3_CONF_VARS']['MAIL']['transport'] = 'no-such-transport';

        $response = $this->handle('POST', 'setup_mfa', self::TOTP_QUERY, $this->sendBody());

        self::assertStringContainsString('could not be sent', (string) $response->getBody());
        self::assertFalse($this->reachedCore);
        $this->handle('POST', 'setup_mfa', self::TOTP_QUERY, $this->verifyBody('123456'));
        self::assertFalse($this->reachedCore);
    }

    #[Test]
    public function aPostWithoutTheSessionNonceDoesNothing(): void
    {
        $this->handle('GET', 'setup_mfa', self::TOTP_QUERY);

        $response = $this->handle(
            'POST',
            'setup_mfa',
            self::TOTP_QUERY,
            ['nr_passkeys_be_email_step' => 'send', 'nr_passkeys_be_email_nonce' => 'forged'],
        );

        self::assertSame('', $this->mailbox());
        self::assertSame(200, $response->getStatusCode());
    }

    #[Test]
    public function parallelEntriesCannotTryMoreCodesThanTheLimitAllows(): void
    {
        $service = $this->get(EmailConfirmationService::class);
        $user    = $this->user();
        $this->sendCodeThroughThePage();
        $code     = $this->mailedCode();
        $snapshot = $user->getSessionData(EmailConfirmationService::SESSION_KEY);

        // Requests that run at the same time each read the session as it was
        // before the others wrote: every entry starts from the same old state.
        for ($i = 0; $i < 5; ++$i) {
            $user->setAndSaveSessionData(EmailConfirmationService::SESSION_KEY, $snapshot);

            try {
                $service->verifyCode($user, $code === self::ZERO_CODE ? '000001' : self::ZERO_CODE);
                self::fail('A wrong code was accepted.');
            } catch (EmailConfirmationException $error) {
                // The fifth entry reaches the limit of the code and voids it.
                self::assertContains(
                    $error->failure,
                    [EmailConfirmationFailure::WrongCode, EmailConfirmationFailure::CodeVoided],
                );
            }
        }

        $user->setAndSaveSessionData(EmailConfirmationService::SESSION_KEY, $snapshot);

        try {
            $service->verifyCode($user, $code);
            self::fail('The entry over the limit was not refused.');
        } catch (EmailConfirmationException $error) {
            self::assertSame(EmailConfirmationFailure::CodeVoided, $error->failure);
        }

        self::assertFalse($service->isConfirmed($user));
    }

    #[Test]
    public function everyEntryIsChargedBeforeTheCodeIsCompared(): void
    {
        $this->sendCodeThroughThePage();
        $before = $this->rateLimitCounters();

        $this->handle('POST', 'setup_mfa', self::TOTP_QUERY, $this->verifyBody($this->mailedCode()));

        // The right code counts against the hourly limit.
        self::assertSame($before + 1, $this->rateLimitCounters());
    }

    #[Test]
    public function theEleventhEntryWithinAnHourIsRefusedEvenWithTheRightCode(): void
    {
        $service = $this->get(EmailConfirmationService::class);
        $user    = $this->user();

        for ($cycle = 0; $cycle < 2; ++$cycle) {
            $this->sendCodeThroughThePage();
            $code = $this->mailedCode();

            for ($i = 0; $i < 5; ++$i) {
                try {
                    $service->verifyCode($user, $code === self::ZERO_CODE ? '000001' : self::ZERO_CODE);
                    self::fail('A wrong code was accepted.');
                } catch (EmailConfirmationException $error) {
                    // The fifth wrong entry voids the code.
                    self::assertContains(
                        $error->failure,
                        [EmailConfirmationFailure::WrongCode, EmailConfirmationFailure::CodeVoided],
                    );
                }
            }

            // Lets the mail limits of this cycle run out; the entry limit stays.
            $this
                ->getConnectionPool()
                ->getConnectionForTable('tx_nrpasskeysbe_rate_limit')
                ->update(
                    'tx_nrpasskeysbe_rate_limit',
                    ['expires_at' => 1],
                    ['attempts' => 1],
                );
        }

        $this->sendCodeThroughThePage();

        try {
            $service->verifyCode($user, $this->mailedCode());
            self::fail('The eleventh entry was not refused.');
        } catch (EmailConfirmationException $error) {
            self::assertSame(EmailConfirmationFailure::TooManyAttempts, $error->failure);
            self::assertGreaterThan(0, $error->waitSeconds);
        }
    }

    #[Test]
    public function aCodeOfAnotherUserIsNotAccepted(): void
    {
        $this->sendCodeThroughThePage();
        $code = $this->mailedCode();
        $this->setUpBackendUser(2);
        $this->setEmail(2, 'other@example.test');

        $this->handle('GET', 'setup_mfa', self::TOTP_QUERY);
        $this->handle('POST', 'setup_mfa', self::TOTP_QUERY, $this->verifyBody($code));

        self::assertFalse($this->reachedCore);
        self::assertFalse($this
            ->get(EmailConfirmationService::class)
            ->isConfirmed($this->user()));
    }

    #[Test]
    public function theProviderOfASaveSurvivesTheConfirmationBecauseTheFormsCarryIt(): void
    {
        // The core edit form posts to mfa?action=save and names the provider in the body only.
        $page = (string) $this
            ->handle('POST', 'mfa', self::SAVE_QUERY, ['identifier' => 'recovery-codes', 'regenerateCodes' => '1'])
            ->getBody();
        self::assertFalse($this->reachedCore);

        $send = $this->formFields($page, 'send');
        self::assertSame('recovery-codes', $send['identifier'] ?? null);

        $response = $this->handle('POST', 'mfa', self::SAVE_QUERY, $send);
        self::assertFalse($this->reachedCore);
        $verify = $this->formFields((string) $response->getBody(), 'verify');
        self::assertSame('recovery-codes', $verify['identifier'] ?? null);

        $response = $this->handle('POST', 'mfa', self::SAVE_QUERY, $verify + ['nr_passkeys_be_email_code' => $this->mailedCode()]);
        parse_str((string) parse_url($response->getHeaderLine('Location'), PHP_URL_QUERY), $query);

        self::assertSame(303, $response->getStatusCode());
        self::assertSame('edit', $query['action'] ?? null);
        self::assertSame('recovery-codes', $query['identifier'] ?? null);
    }

    #[Test]
    public function aProviderThatIsNoIdentifierIsNotCarriedIntoTheForms(): void
    {
        $page = (string) $this
            ->handle('POST', 'mfa', self::SAVE_QUERY, ['identifier' => '"><b>x', 'regenerateCodes' => '1'])
            ->getBody();

        self::assertStringContainsString(self::SEND_FORM_FIELD, $page);
        self::assertStringNotContainsString('name="identifier"', $page);
        self::assertStringNotContainsString('<b>x', $page);
    }

    /**
     * The hidden fields of the form of a step on the confirmation page, as a browser posts them.
     *
     * @return array<string, string>
     */
    private function formFields(string $page, string $step): array
    {
        self::assertSame(
            1,
            preg_match(
                '#<form method="post"><input type="hidden" name="nr_passkeys_be_email_step" value="' . $step . '">(.*?)</form>#s',
                $page,
                $form,
            ),
            $page,
        );
        preg_match_all('/<input type="hidden" name="([^"]+)" value="([^"]*)">/', $form[0], $inputs, PREG_SET_ORDER);
        $fields = [];

        foreach ($inputs as $input) {
            $fields[html_entity_decode($input[1], ENT_QUOTES)] = html_entity_decode($input[2], ENT_QUOTES);
        }

        return $fields;
    }

    #[Test]
    public function aSwitchUserSessionPassesUntouched(): void
    {
        $user       = $this->createStub(BackendUserAuthentication::class);
        $user->user = ['uid' => self::USER_UID];
        $user
            ->method('getOriginalUserIdWhenInSwitchUserMode')
            ->willReturn(99);
        $GLOBALS['BE_USER'] = $user;

        $response = $this->handle('GET', 'setup_mfa', self::TOTP_QUERY);

        self::assertTrue($this->reachedCore);
        self::assertSame('core', (string) $response->getBody());
        self::assertSame('', $this->mailbox());
    }

    #[Test]
    public function aRequestWithoutAnAuthenticatedUserPassesUntouched(): void
    {
        unset($GLOBALS['BE_USER']);

        $response = $this->handle('GET', 'setup_mfa', self::TOTP_QUERY);

        self::assertTrue($this->reachedCore);
        self::assertSame('core', (string) $response->getBody());

        $anonymous          = $this->createStub(BackendUserAuthentication::class);
        $anonymous->user    = ['uid' => 0];
        $GLOBALS['BE_USER'] = $anonymous;
        $this->reachedCore  = false;
        $this->handle('GET', 'setup_mfa', self::TOTP_QUERY);

        self::assertTrue($this->reachedCore);
    }

    #[Test]
    public function aRequestWithoutARouteIdentifierPassesUntouched(): void
    {
        $response = $this->handle('GET', 'setup_mfa', self::TOTP_QUERY, [], false);

        self::assertTrue($this->reachedCore);
        self::assertSame('core', (string) $response->getBody());
        self::assertSame('', $this->mailbox());
    }

    #[Test]
    public function aForcedSetupKeepsTheRedirectTheCorePassesAlongButTheModuleDoesNot(): void
    {
        $query = 'action=activate&identifier=totp&redirect=%2Ftypo3%2Fmain&redirectParams=a%3D1';

        $setup = $this->handle('POST', 'setup_mfa', $query, ['identifier' => 'passkey']);
        parse_str((string) parse_url($setup->getHeaderLine('Location'), PHP_URL_QUERY), $setupQuery);

        self::assertSame(303, $setup->getStatusCode());
        self::assertSame('passkey', $setupQuery['identifier'] ?? null);
        self::assertSame('/typo3/main', $setupQuery['redirect'] ?? null);
        self::assertSame('a=1', $setupQuery['redirectParams'] ?? null);

        $module = $this->handle('POST', 'mfa', $query, ['identifier' => 'passkey']);
        parse_str((string) parse_url($module->getHeaderLine('Location'), PHP_URL_QUERY), $moduleQuery);

        self::assertSame(303, $module->getStatusCode());
        self::assertSame('totp', $moduleQuery['identifier'] ?? null);
        self::assertArrayNotHasKey('redirect', $moduleQuery);
        self::assertArrayNotHasKey('redirectParams', $moduleQuery);
    }

    #[Test]
    public function anExpiredCodeIsRefusedAndTheCodeIsVoid(): void
    {
        $service = $this->get(EmailConfirmationService::class);
        $user    = $this->user();
        $this->sendCodeThroughThePage();
        $code  = $this->mailedCode();
        $state = $user->getSessionData(EmailConfirmationService::SESSION_KEY);
        self::assertIsArray($state);
        $user->setAndSaveSessionData(EmailConfirmationService::SESSION_KEY, [...$state, 'expires' => time() - 1]);

        try {
            $service->verifyCode($user, $code);
            self::fail('An expired code was accepted.');
        } catch (EmailConfirmationException $error) {
            self::assertSame(EmailConfirmationFailure::CodeExpired, $error->failure);
        }

        self::assertFalse($service->hasPendingCode($user));
        self::assertFalse($service->isConfirmed($user));

        // The expired code is gone: entering it again asks for a new one.
        try {
            $service->verifyCode($user, $code);
            self::fail('A voided code was accepted.');
        } catch (EmailConfirmationException $error) {
            self::assertSame(EmailConfirmationFailure::NoCode, $error->failure);
        }
    }

    /**
     * @param array<string, string> $body
     */
    private function handle(
        string $method,
        string $routeIdentifier,
        string $query,
        array $body = [],
        bool $withRoute = true,
    ): ResponseInterface {
        $request = new ServerRequest(
            self::BASE . 'setup/mfa' . ($query === '' ? '' : '?' . $query),
            $method,
            'php://input',
            [],
            [
                'REMOTE_ADDR' => '127.0.0.1',
                'HTTP_HOST'   => 'typo3-testing.local',
                'REQUEST_URI' => '/typo3/setup/mfa?' . $query,
            ],
        );
        parse_str($query, $queryParams);
        $request = $request
            ->withQueryParams($queryParams)
            ->withParsedBody($method === 'POST' ? $body : null)
            ->withAttribute(
                'normalizedParams',
                NormalizedParams::createFromRequest($request),
            );

        if ($withRoute) {
            $request = $request->withAttribute(
                'route',
                (new Route('/' . $routeIdentifier, []))->setOption('_identifier', $routeIdentifier),
            );
        }

        $middleware = $this->get(MfaSetupEmailConfirmation::class);

        return $middleware->process(
            $request,
            new class ($this) implements RequestHandlerInterface {
                public function __construct(private readonly MfaSetupEmailConfirmationTest $test) {}

                public function handle(ServerRequestInterface $request): ResponseInterface
                {
                    $this->test->coreReached();

                    return new HtmlResponse('core');
                }
            },
        );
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
        return [
            'nr_passkeys_be_email_step'  => 'verify',
            'nr_passkeys_be_email_nonce' => $this->nonce(),
            'nr_passkeys_be_email_code'  => $code,
        ];
    }

    /** The nonce the page of the session carries in its forms. */
    private function nonce(): string
    {
        $page = (string) $this
            ->handle('GET', 'setup_mfa', self::TOTP_QUERY)
            ->getBody();
        self::assertSame(1, preg_match('/name="nr_passkeys_be_email_nonce" value="([0-9a-f]+)"/', $page, $match), $page);

        return $match[1];
    }

    /**
     * @param array<string, string> $extraBody
     */
    private function sendCodeThroughThePage(
        string $route = 'setup_mfa',
        string $query = self::TOTP_QUERY,
        array $extraBody = [],
    ): void {
        $response = $this->handle('POST', $route, $query, $this->sendBody() + $extraBody);
        self::assertSame(200, $response->getStatusCode());
        self::assertStringContainsString(
            'name="nr_passkeys_be_email_step" value="verify"',
            (string) $response->getBody(),
        );
    }

    private function mailedCode(): string
    {
        self::assertGreaterThan(
            0,
            preg_match_all('/ is (\d{6})\. It is valid/', quoted_printable_decode($this->mailbox()), $matches),
        );

        return $matches[1][array_key_last($matches[1])];
    }

    /** The number of live rate limit counters. */
    private function rateLimitCounters(): int
    {
        return $this
            ->getConnectionPool()
            ->getConnectionForTable('tx_nrpasskeysbe_rate_limit')
            ->count(
                '*',
                'tx_nrpasskeysbe_rate_limit',
                [],
            );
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
        $this
            ->getConnectionPool()
            ->getConnectionForTable('be_users')
            ->update(
                'be_users',
                ['email' => $address],
                ['uid' => $uid],
            );
    }
}
