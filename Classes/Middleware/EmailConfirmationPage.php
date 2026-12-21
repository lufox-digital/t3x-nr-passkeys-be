<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Middleware;

use Netresearch\NrPasskeysBe\Domain\Dto\EmailConfirmationPageState;
use Netresearch\NrPasskeysBe\Domain\Enum\EmailConfirmationFailure;
use Netresearch\NrPasskeysBe\Service\EmailConfirmationMessages;
use Netresearch\NrPasskeysBe\Utility\TranslationTrait;
use TYPO3\CMS\Core\Authentication\BackendUserAuthentication;
use TYPO3\CMS\Core\Http\HtmlResponse;
use TYPO3\CMS\Core\Information\Typo3Version;
use TYPO3\CMS\Core\Localization\LanguageService;
use TYPO3\CMS\Core\Localization\Locale;

use function htmlspecialchars;

/**
 * The page that asks for the emailed code in place of a second factor setup.
 *
 * Standalone HTML like the passkey setup interstitial: on the forced MFA setup
 * the core renders no module, and the page has to work the same on TYPO3
 * 12.4, 13.4 and 14.3. It holds forms and no script.
 *
 * @internal
 */
final readonly class EmailConfirmationPage
{
    use TranslationTrait;

    public function __construct(private EmailConfirmationMessages $messages) {}

    public function render(BackendUserAuthentication $user, EmailConfirmationPageState $state): HtmlResponse
    {
        $nonce       = $state->nonce;
        $codePending = $state->codePending;
        $sent        = $state->sent;
        $failure     = $state->failure;
        $waitSeconds = $state->waitSeconds;
        $cancelUrl   = $state->cancelUrl;
        $cancelLabel = $state->cancelLabel;
        $e           = static fn (string $value): string => htmlspecialchars($value, ENT_QUOTES, 'UTF-8');

        $title = $e($this->translate('emailConfirmation.title', 'Confirm your email address'));
        $intro = $e(
            $this->translate(
                'emailConfirmation.intro',
                'Before a second factor is set up, a code is sent to the email address of your account. Enter the code to continue.',
            ),
        );
        $notice = '';

        if ($failure instanceof EmailConfirmationFailure) {
            $notice = '<p class="notice error" role="alert">' . $e($this->messages->forFailure($failure, $waitSeconds)) . '</p>';
        } elseif ($sent) {
            $notice = '<p class="notice" role="status">' . $e(
                $this->translate(
                    'emailConfirmation.sent',
                    'A code was sent to the email address of your account. It is valid for 10 minutes.',
                ),
            ) . '</p>';
        }

        $nonceField = '<input type="hidden" name="nr_passkeys_be_email_nonce" value="' . $e($nonce) . '">';

        // The core edit form names the provider in the body only; the forms of this page post to the same URL.
        if (preg_match(EmailConfirmationPageState::PROVIDER_PATTERN, $state->provider) === 1) {
            $nonceField .= '<input type="hidden" name="identifier" value="' . $e($state->provider) . '">';
        }

        $sendLabel = $e(
            $this->translate(
                $codePending ? 'emailConfirmation.button.resend' : 'emailConfirmation.button.send',
                $codePending ? 'Send a new code' : 'Send code',
            ),
        );
        $sendForm   = '<form method="post"><input type="hidden" name="nr_passkeys_be_email_step" value="send">' . $nonceField . '<button type="submit" class="' . ($codePending ? 'btn-secondary' : 'btn-primary') . '">' . $sendLabel . '</button></form>';
        $verifyForm = '';

        if ($codePending) {
            $codeLabel  = $e($this->translate('emailConfirmation.code.label', 'Code'));
            $confirm    = $e($this->translate('emailConfirmation.button.confirm', 'Confirm'));
            $verifyForm = '<form method="post"><input type="hidden" name="nr_passkeys_be_email_step" value="verify">' . $nonceField . '<label for="nr-passkeys-be-email-code">' . $codeLabel . '</label><input type="text" id="nr-passkeys-be-email-code" name="nr_passkeys_be_email_code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required autofocus><button type="submit" class="btn-primary">' . $confirm . '</button></form>';
        }

        $cancel      = '<a class="cancel" href="' . $e($cancelUrl) . '">' . $e($cancelLabel) . '</a>';
        $htmlLang    = $e($this->languageCode());
        $colorScheme = $e(
            PasskeySetupInterstitial::colorSchemeFor(
                $user->uc,
                $user->getTSConfig(),
                (new Typo3Version())->getMajorVersion(),
            ),
        );

        return new HtmlResponse(
            <<<HTML
                <!DOCTYPE html>
                <html lang="{$htmlLang}" data-color-scheme="{$colorScheme}">
                <head>
                    <meta charset="UTF-8">
                    <meta name="viewport" content="width=device-width, initial-scale=1.0">
                    <title>{$title}</title>
                    <style>
                        :root { color-scheme: light dark; --bg: light-dark(#ffffff, #1e1e1e); --text: light-dark(#313131, #e0e0e0); --muted: light-dark(#6a6a6a, #b0b0b0); --surface: light-dark(#f5f5f5, #2a2a2a); --border: light-dark(#cccccc, #444444); --accent: #2563EB; --focus: light-dark(#2563EB, #60A5FA); --error: light-dark(#b00020, #ff8a80); }
                        :root[data-color-scheme="light"] { color-scheme: light; }
                        :root[data-color-scheme="dark"] { color-scheme: dark; }
                        body { margin: 0; background: var(--bg); color: var(--text); font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; display: flex; align-items: center; justify-content: center; min-height: 100vh; }
                        main { max-width: 480px; padding: 32px; }
                        h1 { font-size: 24px; margin: 0 0 12px; }
                        p { line-height: 1.6; color: var(--muted); }
                        .notice { padding: 12px 16px; border: 1px solid var(--border); border-radius: 6px; background: var(--surface); color: var(--text); }
                        .notice.error { border-color: var(--error); color: var(--error); }
                        form { display: flex; flex-direction: column; gap: 8px; margin: 16px 0; }
                        input[type="text"] { padding: 10px; font-size: 18px; letter-spacing: 0.2em; border: 1px solid var(--border); border-radius: 4px; background: var(--bg); color: var(--text); }
                        button { padding: 10px 24px; font-size: 15px; border-radius: 4px; border: 1px solid var(--border); cursor: pointer; }
                        .btn-primary { background: var(--accent); color: #ffffff; border-color: var(--accent); font-weight: 600; }
                        .btn-secondary { background: transparent; color: var(--text); }
                        .cancel { color: var(--muted); }
                        button:focus-visible, input:focus-visible, a:focus-visible { outline: 2px solid var(--focus); outline-offset: 2px; }
                    </style>
                </head>
                <body>
                    <main>
                        <h1>{$title}</h1>
                        <p>{$intro}</p>
                        {$notice}
                        {$verifyForm}
                        {$sendForm}
                        <p>{$cancel}</p>
                    </main>
                </body>
                </html>
                HTML,
        );
    }

    private function languageCode(): string
    {
        $lang = $GLOBALS['LANG'] ?? null;

        if ($lang instanceof LanguageService) {
            $locale = $lang->getLocale();

            if ($locale instanceof Locale && $locale->getLanguageCode() !== '') {
                return $locale->getLanguageCode();
            }
        }

        return 'en';
    }
}
