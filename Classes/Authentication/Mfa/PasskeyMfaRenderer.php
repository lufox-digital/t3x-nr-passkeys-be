<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Authentication\Mfa;

use Netresearch\NrPasskeysBe\Domain\Enum\AssertionPurpose;
use Netresearch\NrPasskeysBe\Service\ExtensionConfigurationService;
use Netresearch\NrPasskeysBe\Service\WebAuthnService;
use Netresearch\NrPasskeysBe\Utility\TranslationTrait;
use Psr\Log\LoggerInterface;
use Throwable;
use TYPO3\CMS\Backend\Routing\UriBuilder;
use TYPO3\CMS\Core\Authentication\AbstractUserAuthentication;
use TYPO3\CMS\Core\Page\PageRenderer;

use function htmlspecialchars;
use function sprintf;

/**
 * The HTML that PasskeyMfaProvider::handleRequest() answers on the core MFA
 * pages: setting the provider up, the challenge at login and the edit view.
 *
 * Every view carries the options of a ceremony and a signed challenge token
 * for MfaPasskey.js, which fills hidden fields of the core form with the
 * browser's answer. A view that cannot create its options says so instead of
 * leaving an empty form; at login that notice also keeps the form from
 * posting (see blockSubmit()).
 */
final readonly class PasskeyMfaRenderer
{
    use TranslationTrait;

    public function __construct(
        private WebAuthnService $webAuthnService,
        private PasskeyMfaUserReader $users,
        private ExtensionConfigurationService $configService,
        private PageRenderer $pageRenderer,
        private UriBuilder $uriBuilder,
        private LoggerInterface $logger,
    ) {}

    /**
     * @param 'setup'|'edit'|string $view Any other value renders the challenge at login
     */
    public function render(string $view, AbstractUserAuthentication $user): string
    {
        return match ($view) {
            'setup' => $this->renderSetup($user),
            'edit'  => $this->renderEdit($user),
            default => $this->renderAuth($user),
        };
    }

    private function renderSetup(AbstractUserAuthentication $user): string
    {
        if ($this->users->isSwitchedTo($user)) {
            return sprintf(
                '<div class="alert alert-warning" role="alert">%s</div>',
                $this->escape(
                    $this->translate(
                        'mfa.setup.switchUser',
                        'You switched to this user. A passkey cannot be set up for a user you switched to.',
                    ),
                ),
            );
        }

        if ($this->users->passkeyCount($user) > 0) {
            return $this->renderAssertion(
                $user,
                'confirm',
                $this->translate(
                    'mfa.setup.confirm',
                    'You already have a passkey. Select the button below and confirm with one of your passkeys. It then also counts as your second factor.',
                ),
            );
        }

        return $this->renderRegistration($user);
    }

    private function renderRegistration(AbstractUserAuthentication $user): string
    {
        $uid = $this->users->uid($user);

        try {
            $options = $this->webAuthnService->createRegistrationOptions(
                beUserUid: $uid,
                username: $this->users->username($user),
                displayName: $this->users->displayName($user),
            );
            $optionsJson = $this->webAuthnService->serializeCreationOptions($options->options);
        } catch (Throwable $e) {
            $this->logger->error(
                'Passkey MFA setup options unavailable',
                ['be_user_uid' => $uid, 'exception' => $e::class],
            );

            return $this->unavailable();
        }

        $this->loadScript();

        return sprintf(
            '<div class="nr-passkeys-mfa" data-nr-passkey-mfa="setup" data-options="%s" data-challenge-token="%s" data-challenge-ttl="%d"><p>%s</p><div class="form-group mb-3"><label class="form-label" for="nr-passkey-mfa-label">%s</label><input type="text" class="form-control" id="nr-passkey-mfa-label" name="%s" value="Passkey" maxlength="128" autocomplete="off"></div><input type="hidden" name="%s" value=""><input type="hidden" name="%s" value=""><input type="hidden" name="%s" value=""><div class="alert alert-danger d-none" role="alert" data-nr-passkey-mfa-error></div></div>',
            $this->escape($optionsJson),
            $this->escape($options->challengeToken),
            $this->challengeTtl(),
            $this->escape(
                $this->translate(
                    'mfa.setup.instructions',
                    'Select the button below. Your browser or device then asks you to create a passkey, for example with your fingerprint, your face or a security key. This passkey also signs you in without a password from now on.',
                ),
            ),
            $this->escape($this->translate('mfa.setup.label', 'Name of the passkey')),
            PasskeyMfaProvider::FIELD_LABEL,
            PasskeyMfaProvider::FIELD_CREDENTIAL,
            PasskeyMfaProvider::FIELD_CHALLENGE_TOKEN,
            PasskeyMfaProvider::FIELD_DISCOVERABLE,
        );
    }

    private function renderAuth(AbstractUserAuthentication $user): string
    {
        if ($this->users->passkeyCount($user) === 0) {
            return $this->blockSubmit(
                sprintf(
                    '<div class="alert alert-warning" role="alert">%s</div>',
                    $this->escape(
                        $this->translate(
                            'mfa.auth.noPasskey',
                            'You have no passkey left. Use another method to sign in, or ask an administrator to deactivate the passkey as your second factor.',
                        ),
                    ),
                ),
            );
        }

        return $this->renderAssertion(
            $user,
            'auth',
            $this->translate('mfa.auth.instructions', 'Select the button below and confirm with one of your passkeys.'),
        );
    }

    /**
     * @param 'auth'|'confirm' $mode
     */
    private function renderAssertion(AbstractUserAuthentication $user, string $mode, string $instructions): string
    {
        $uid = $this->users->uid($user);

        try {
            $options     = $this->webAuthnService->createAssertionOptions($this->users->username($user), $uid, AssertionPurpose::Mfa);
            $optionsJson = $this->webAuthnService->serializeRequestOptions($options->options);
        } catch (Throwable $e) {
            $this->logger->error('Passkey MFA options unavailable', ['be_user_uid' => $uid, 'exception' => $e::class]);

            return $mode === 'auth' ? $this->blockSubmit($this->unavailable()) : $this->unavailable();
        }

        $this->loadScript();

        return sprintf(
            '<div class="nr-passkeys-mfa" data-nr-passkey-mfa="%s" data-options="%s" data-challenge-token="%s" data-challenge-ttl="%d"><p>%s</p><input type="hidden" name="%s" value=""><input type="hidden" name="%s" value=""><div class="alert alert-danger d-none" role="alert" data-nr-passkey-mfa-error></div></div>',
            $mode,
            $this->escape($optionsJson),
            $this->escape($options->challengeToken),
            $this->challengeTtl(),
            $this->escape($instructions),
            PasskeyMfaProvider::FIELD_CREDENTIAL,
            PasskeyMfaProvider::FIELD_CHALLENGE_TOKEN,
        );
    }

    private function renderEdit(AbstractUserAuthentication $user): string
    {
        $count = $this->users->passkeyCount($user);

        try {
            $manageUrl = (string) $this->uriBuilder->buildUriFromRoute('user_setup');
        } catch (Throwable) {
            $manageUrl = '';
        }

        $link = $manageUrl === '' ? '' : sprintf(
            ' <a href="%s">%s</a>',
            $this->escape($manageUrl),
            $this->escape($this->translate('mfa.edit.manage', 'Manage your passkeys in the user settings.')),
        );

        return sprintf(
            '<p>%s%s</p>',
            $this->escape(
                sprintf(
                    $this->translate(
                        'mfa.edit.count',
                        'Passkeys registered: %d. Each of them signs you in and counts as your second factor.',
                    ),
                    $count,
                ),
            ),
            $link,
        );
    }

    private function unavailable(): string
    {
        return sprintf(
            '<div class="alert alert-danger" role="alert">%s</div>',
            $this->escape(
                $this->translate(
                    'mfa.unavailable',
                    'Passkeys are unavailable at the moment. Choose another method or try again later.',
                ),
            ),
        );
    }

    /**
     * A challenge form without passkey fields makes the core MFA controller
     * cancel the login and log the user off. MfaPasskey.js keeps a form with
     * this container from posting, so the user stays on the page with the
     * notice and can choose another method.
     */
    private function blockSubmit(string $notice): string
    {
        $this->loadScript();

        return sprintf('<div class="nr-passkeys-mfa" data-nr-passkey-mfa="blocked">%s</div>', $notice);
    }

    private function loadScript(): void
    {
        $this->pageRenderer->addInlineLanguageLabelFile(
            'EXT:nr_passkeys_be/Resources/Private/Language/locallang.xlf',
            'js.mfa.',
        );
        $this->pageRenderer->loadJavaScriptModule('@netresearch/nr-passkeys-be/MfaPasskey.js');
    }

    private function challengeTtl(): int
    {
        return $this->configService
            ->getConfiguration()
            ->getChallengeTtlSeconds();
    }

    private function escape(string $value): string
    {
        return htmlspecialchars($value, ENT_QUOTES | ENT_HTML5, 'UTF-8');
    }
}
