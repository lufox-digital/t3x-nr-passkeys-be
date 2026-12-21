<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Middleware;

use Netresearch\NrPasskeysBe\Domain\Dto\EmailConfirmationPageState;
use Netresearch\NrPasskeysBe\Domain\Enum\EmailConfirmationFailure;
use Netresearch\NrPasskeysBe\Service\EmailConfirmationException;
use Netresearch\NrPasskeysBe\Service\EmailConfirmationService;
use Netresearch\NrPasskeysBe\Utility\TranslationTrait;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;
use Psr\Log\LoggerInterface;
use TYPO3\CMS\Backend\Routing\Route;
use TYPO3\CMS\Backend\Routing\UriBuilder;
use TYPO3\CMS\Core\Authentication\BackendUserAuthentication;
use TYPO3\CMS\Core\Http\JsonResponse;
use TYPO3\CMS\Core\Http\RedirectResponse;

use function in_array;
use function is_array;
use function is_numeric;
use function is_scalar;
use function is_string;
use function preg_match;

/**
 * Holds back every request that adds a second factor until the session has
 * confirmed the email address of the account with a mailed code.
 *
 * Gated, as the core routes read their input:
 *
 * - setup_mfa (forced setup after login): action "setup" with an identifier
 *   (query) and action "activate" (query action, identifier in the body);
 * - mfa (the user's MFA module): action and identifier from the query, then
 *   from the body; actions "setup" with an identifier and "activate";
 * - the registration of a passkey in the user settings (AJAX).
 *
 * On "mfa" two more actions are gated, because a provider may create a
 * credential in them:
 *
 * - "unlock" for every provider: RecoveryCodesProvider::unlock() generates and
 *   shows a new set of codes when the provider is locked and its codes are
 *   used up (the same in 12.4, 13.4 and 14.3);
 * - "save" for every provider except the ones that create nothing there:
 *   "totp" (TotpProvider::update() writes at most the name of an active
 *   provider), "passkey" (PasskeyMfaProvider::update() writes nothing) and
 *   "recovery-codes" without regenerateCodes (with it, RecoveryCodesProvider::update()
 *   replaces the codes). An identifier that is not known counts as a provider
 *   that may create a credential.
 *
 * "edit" only renders the form and is not gated.
 *
 * The AJAX route ajax_mfa only deactivates and is not gated. The middleware
 * runs before the core's Sudo Mode check, which the dispatcher makes after the
 * middleware stack, so the code is asked for before the password.
 */
final readonly class MfaSetupEmailConfirmation implements MiddlewareInterface
{
    use TranslationTrait;

    private const STEP_FIELD = 'nr_passkeys_be_email_step';

    private const NONCE_FIELD = 'nr_passkeys_be_email_nonce';

    private const CODE_FIELD = 'nr_passkeys_be_email_code';

    /** @var list<string> Providers whose "save" in the MFA module creates no credential */
    private const SAVE_WITHOUT_CREDENTIAL = ['totp', 'passkey'];

    /** @var list<string> */
    private const REGISTRATION_ROUTES = ['ajax_passkeys_manage_registration_options', 'ajax_passkeys_manage_registration_verify'];

    public function __construct(
        private EmailConfirmationService $confirmation,
        private EmailConfirmationPage $page,
        private UriBuilder $uriBuilder,
        private LoggerInterface $logger,
    ) {}

    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        if (!$this->confirmation->isRequired()) {
            return $handler->handle($request);
        }

        $user = $GLOBALS['BE_USER'] ?? null;

        // A switch-user session acts as an administrator on behalf of the account.
        if (!$user instanceof BackendUserAuthentication || !is_array($user->user) || !is_numeric($user->user['uid'] ?? null) || (int) $user->user['uid'] === 0 || $user->getOriginalUserIdWhenInSwitchUserMode() !== null) {
            return $handler->handle($request);
        }

        $route      = $request->getAttribute('route');
        $identifier = $route instanceof Route ? $route->getOption('_identifier') : null;

        if (!is_string($identifier)) {
            return $handler->handle($request);
        }

        if (in_array($identifier, self::REGISTRATION_ROUTES, true)) {
            if ($this->confirmation->isConfirmed($user)) {
                return $handler->handle($request);
            }

            return new JsonResponse(
                [
                    'error'                     => $this->translate('emailConfirmation.error.required', 'Confirm your email address first.'),
                    'emailConfirmationRequired' => true,
                ],
                403,
            );
        }

        $gate = $this->gate($request, $identifier);

        if ($gate === null || $this->confirmation->isConfirmed($user)) {
            return $handler->handle($request);
        }

        return $this->confirm($request, $user, $identifier, $gate);
    }

    /**
     * @param array{action: string, provider: string} $gate
     */
    private function confirm(
        ServerRequestInterface $request,
        BackendUserAuthentication $user,
        string $route,
        array $gate,
    ): ResponseInterface {
        $body = $request->getParsedBody();
        $body = is_array($body) ? $body : [];
        $step = $request->getMethod() === 'POST' ? self::text($body[self::STEP_FIELD] ?? null) : '';

        if ($step === '' && $gate['action'] === 'activate') {
            return new RedirectResponse($this->setupUrl($request, $route, $gate['provider'], $gate['action']), 303);
        }

        $failure = null;
        $sent    = false;

        if ($step !== '' && !$this->confirmation->isNonce($user, self::text($body[self::NONCE_FIELD] ?? null))) {
            $this->logger->warning('Email confirmation form without a valid nonce', ['route' => $route]);
        } elseif ($step === 'send') {
            try {
                $this->confirmation->sendCode($user);
                $sent = true;
            } catch (EmailConfirmationException $error) {
                $failure = $error;
            }
        } elseif ($step === 'verify') {
            try {
                $this->confirmation->verifyCode($user, self::text($body[self::CODE_FIELD] ?? null));

                return new RedirectResponse($this->setupUrl($request, $route, $gate['provider'], $gate['action']), 303);
            } catch (EmailConfirmationException $error) {
                $failure = $error;
            }
        }

        return $this->page->render(
            $user,
            new EmailConfirmationPageState(
                nonce: $this->confirmation->nonce($user),
                codePending: $this->confirmation->hasPendingCode($user),
                sent: $sent,
                failure: $failure instanceof EmailConfirmationException ? $failure->failure : EmailConfirmationFailure::NoCode,
                failed: $failure instanceof EmailConfirmationException,
                waitSeconds: $failure instanceof EmailConfirmationException ? $failure->waitSeconds : 0,
                cancelUrl: $route === 'mfa' ? (string) $this->uriBuilder->buildUriFromRoute('mfa', ['action' => 'overview']) : (string) $this->uriBuilder->buildUriFromRoute('setup_mfa', ['action' => 'cancel']),
                provider: $gate['provider'],
                cancelLabel: $route === 'mfa' ? $this->translate('emailConfirmation.cancel.module', 'Back to the overview') : $this->translate('emailConfirmation.cancel.setup', 'Cancel and sign out'),
            ),
        );
    }

    /**
     * The action and the identifier of a request that adds a second factor, as
     * the core route reads them; null for any other request.
     *
     * @return array{action: string, provider: string}|null
     */
    private function gate(ServerRequestInterface $request, string $route): ?array
    {
        $query = $request->getQueryParams();
        $body  = $request->getParsedBody();
        $body  = is_array($body) ? $body : [];

        if ($route === 'setup_mfa') {
            $action   = self::text($query['action'] ?? null) ?: 'setup';
            $provider = self::text($action === 'activate' ? $body['identifier'] ?? null : $query['identifier'] ?? null);
        } elseif ($route === 'mfa') {
            $action   = self::text($query['action'] ?? $body['action'] ?? null) ?: 'overview';
            $provider = self::text($query['identifier'] ?? $body['identifier'] ?? null);
        } else {
            return null;
        }

        // The recovery codes provider replaces its codes on "save" with
        // regenerateCodes, which creates new ways to pass the second factor
        // (RecoveryCodesProvider::update(), the same in 12.4, 13.4 and 14.3).
        // The forms of the confirmation page post to the same URL without it.
        $regeneratesCodes = (bool) ($body['regenerateCodes'] ?? false) || self::text($body[self::STEP_FIELD] ?? null) !== '';
        $saveCreatesNone  = in_array($provider, self::SAVE_WITHOUT_CREDENTIAL, true) || $provider === 'recovery-codes' && !$regeneratesCodes;
        $addsCredential   = $route === 'mfa' && ($action === 'unlock' || $action === 'save' && !$saveCreatesNone);

        if ($action === 'activate' || $addsCredential || $action === 'setup' && $provider !== '') {
            return ['action' => $action, 'provider' => $provider];
        }

        return null;
    }

    /**
     * The setup of the provider on the route, built from the route and the
     * identifier and never from a URL in the request. A forced setup keeps the
     * redirect the core passes along, which the core checks itself.
     */
    private function setupUrl(ServerRequestInterface $request, string $route, string $provider, string $action): string
    {
        $parameters = $route === 'mfa' ? ['action' => $action === 'save' ? 'edit' : ($action === 'unlock' ? 'unlock' : 'setup')] : [];

        if (preg_match(EmailConfirmationPageState::PROVIDER_PATTERN, $provider) === 1) {
            $parameters['identifier'] = $provider;
        }

        if ($route === 'setup_mfa') {
            $query = $request->getQueryParams();

            foreach (['redirect', 'redirectParams'] as $name) {
                $value = self::text($query[$name] ?? null);

                if ($value !== '') {
                    $parameters[$name] = $value;
                }
            }
        }

        return (string) $this->uriBuilder->buildUriFromRoute($route, $parameters);
    }

    private static function text(mixed $value): string
    {
        return is_scalar($value) ? (string) $value : '';
    }
}
