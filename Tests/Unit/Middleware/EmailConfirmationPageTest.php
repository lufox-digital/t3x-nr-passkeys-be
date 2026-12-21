<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Tests\Unit\Middleware;

use Netresearch\NrPasskeysBe\Domain\Dto\EmailConfirmationPageState;
use Netresearch\NrPasskeysBe\Domain\Enum\EmailConfirmationFailure;
use Netresearch\NrPasskeysBe\Middleware\EmailConfirmationPage;
use Netresearch\NrPasskeysBe\Service\EmailConfirmationMessages;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\UsesClass;
use PHPUnit\Framework\TestCase;
use TYPO3\CMS\Core\Authentication\BackendUserAuthentication;
use TYPO3\CMS\Core\Information\Typo3Version;
use TYPO3\CMS\Core\Localization\LanguageService;
use TYPO3\CMS\Core\Localization\Locale;

use function str_repeat;
use function substr_count;

#[CoversClass(EmailConfirmationPage::class)]
#[CoversClass(EmailConfirmationPageState::class)]
#[UsesClass(EmailConfirmationMessages::class)]
final class EmailConfirmationPageTest extends TestCase
{
    private EmailConfirmationPage $subject;

    protected function setUp(): void
    {
        unset($GLOBALS['LANG']);
        $this->subject = new EmailConfirmationPage(new EmailConfirmationMessages());
    }

    #[Test]
    public function withoutACodeThePageOffersToSendOneAndShowsNoNotice(): void
    {
        $response = $this->subject->render($this->user(), $this->state());
        $body     = (string) $response->getBody();

        self::assertSame(200, $response->getStatusCode());
        self::assertStringContainsString('<title>Confirm your email address</title>', $body);
        self::assertStringContainsString('<html lang="en"', $body);
        self::assertStringContainsString(
            '<form method="post"><input type="hidden" name="nr_passkeys_be_email_step" value="send"><input type="hidden" name="nr_passkeys_be_email_nonce" value="abc123"><button type="submit" class="btn-primary">Send code</button></form>',
            $body,
        );
        self::assertStringNotContainsString('nr_passkeys_be_email_code', $body);
        self::assertStringNotContainsString('role="alert"', $body);
        self::assertStringNotContainsString('role="status"', $body);
        self::assertStringContainsString(
            '<a class="cancel" href="/typo3/setup/mfa?action=cancel">Cancel and sign out</a>',
            $body,
        );
    }

    #[Test]
    public function aPendingCodeShowsTheEntryFormAndOffersANewCodeAsTheSecondaryAction(): void
    {
        $body = (string) $this->subject
            ->render($this->user(), $this->state(codePending: true, sent: true))
            ->getBody();

        self::assertStringContainsString(
            '<p class="notice" role="status">A code was sent to the email address of your account. It is valid for 10 minutes.</p>',
            $body,
        );
        self::assertStringContainsString('name="nr_passkeys_be_email_step" value="verify"', $body);
        self::assertStringContainsString(
            'name="nr_passkeys_be_email_code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required autofocus',
            $body,
        );
        self::assertStringContainsString('<label for="nr-passkeys-be-email-code">Code</label>', $body);
        self::assertStringContainsString('>Confirm</button>', $body);
        self::assertStringContainsString('<button type="submit" class="btn-secondary">Send a new code</button>', $body);
        self::assertStringNotContainsString('>Send code</button>', $body);
    }

    #[Test]
    public function aFailureIsShownAsAnAlertAndTakesThePlaceOfTheSentNotice(): void
    {
        $body = (string) $this->subject
            ->render(
                $this->user(),
                $this->state(codePending: true, sent: true, failure: EmailConfirmationFailure::WrongCode),
            )
            ->getBody();

        self::assertStringContainsString('<p class="notice error" role="alert">The code is not correct.</p>', $body);
        self::assertStringNotContainsString('role="status"', $body);
    }

    #[Test]
    public function aFailureWithAWaitNamesTheWait(): void
    {
        $body = (string) $this->subject
            ->render(
                $this->user(),
                $this->state(failure: EmailConfirmationFailure::TooManyMails, waitSeconds: 45),
            )
            ->getBody();

        self::assertStringContainsString(
            'role="alert">Too many codes were requested. Wait 45 seconds before requesting another one.</p>',
            $body,
        );
    }

    #[Test]
    public function valuesOfTheStateAreEscaped(): void
    {
        $body = (string) $this->subject
            ->render(
                $this->user(),
                new EmailConfirmationPageState(
                    '"><script>x</script>',
                    false,
                    false,
                    EmailConfirmationFailure::NoCode,
                    false,
                    0,
                    '/a?b="c"&d=<e>',
                    '<b>Back</b>',
                    '',
                ),
            )
            ->getBody();

        self::assertStringNotContainsString('<script>x</script>', $body);
        self::assertStringNotContainsString('<b>Back</b>', $body);
        self::assertStringContainsString('value="&quot;&gt;&lt;script&gt;x&lt;/script&gt;"', $body);
        self::assertStringContainsString('href="/a?b=&quot;c&quot;&amp;d=&lt;e&gt;"', $body);
        self::assertStringContainsString('&lt;b&gt;Back&lt;/b&gt;', $body);
    }

    #[Test]
    public function bothFormsCarryTheProviderAsAHiddenFieldWhenItIsAnIdentifier(): void
    {
        $body = (string) $this->subject
            ->render($this->user(), $this->state(codePending: true, provider: 'recovery-codes'))
            ->getBody();

        self::assertSame(2, substr_count($body, '<input type="hidden" name="identifier" value="recovery-codes">'));
    }

    #[Test]
    public function aProviderThatIsNoIdentifierIsNotCarried(): void
    {
        foreach (['', '"><script>', str_repeat('a', 65), 'a b'] as $provider) {
            $body = (string) $this->subject
                ->render($this->user(), $this->state(codePending: true, provider: $provider))
                ->getBody();

            self::assertStringNotContainsString('name="identifier"', $body, $provider);
        }
    }

    #[Test]
    public function theStateReadsTheFailureOnlyWhenOneWasRefused(): void
    {
        $refused = new EmailConfirmationPageState('n', false, false, EmailConfirmationFailure::WrongCode, true, 0, '/', 'Back', '');
        $none    = new EmailConfirmationPageState(
            'n',
            false,
            false,
            EmailConfirmationFailure::WrongCode,
            false,
            0,
            '/',
            'Back',
            '',
        );

        self::assertSame(EmailConfirmationFailure::WrongCode, $refused->failure);
        self::assertNull($none->failure);
    }

    #[Test]
    public function theLanguageAndTheTextsComeFromTheLanguageServiceOfTheUser(): void
    {
        $locale = $this->createStub(Locale::class);
        $locale
            ->method('getLanguageCode')
            ->willReturn('de');
        $language = $this->createStub(LanguageService::class);
        $language
            ->method('getLocale')
            ->willReturn($locale);
        $language
            ->method('sL')
            ->willReturnCallback(
                static fn (
                    string $key,
                ): string => $key === 'LLL:EXT:nr_passkeys_be/Resources/Private/Language/locallang.xlf:emailConfirmation.title' ? 'E-Mail bestätigen' : '',
            );
        $GLOBALS['LANG'] = $language;

        $body = (string) $this->subject
            ->render($this->user(), $this->state())
            ->getBody();

        self::assertStringContainsString('<html lang="de"', $body);
        self::assertStringContainsString('<title>E-Mail bestätigen</title>', $body);

        // A text the language file lacks stays English.
        self::assertStringContainsString('>Send code</button>', $body);
    }

    #[Test]
    public function theColorSchemeFollowsTheSettingOfTheUserFromTypo3Thirteen(): void
    {
        $expected = (new Typo3Version())->getMajorVersion() < 13 ? 'light' : 'dark';

        $body = (string) $this->subject
            ->render($this->user(['colorScheme' => 'dark']), $this->state())
            ->getBody();

        self::assertStringContainsString('data-color-scheme="' . $expected . '"', $body);
    }

    /**
     * @param array<string, mixed> $uc
     */
    private function user(array $uc = []): BackendUserAuthentication
    {
        $user     = $this->createStub(BackendUserAuthentication::class);
        $user->uc = $uc;
        $user
            ->method('getTSConfig')
            ->willReturn([]);

        return $user;
    }

    private function state(
        bool $codePending = false,
        bool $sent = false,
        ?EmailConfirmationFailure $failure = null,
        int $waitSeconds = 0,
        string $provider = '',
    ): EmailConfirmationPageState {
        return new EmailConfirmationPageState(
            'abc123',
            $codePending,
            $sent,
            $failure ?? EmailConfirmationFailure::NoCode,
            $failure instanceof EmailConfirmationFailure,
            $waitSeconds,
            '/typo3/setup/mfa?action=cancel',
            'Cancel and sign out',
            $provider,
        );
    }
}
