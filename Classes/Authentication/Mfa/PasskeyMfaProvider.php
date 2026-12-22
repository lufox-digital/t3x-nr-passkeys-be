<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Authentication\Mfa;

use BackedEnum;
use Doctrine\DBAL\Exception as DatabaseException;
use Netresearch\NrPasskeysBe\Domain\Enum\AssertionPurpose;
use Netresearch\NrPasskeysBe\Domain\Enum\CredentialDiscoverability;
use Netresearch\NrPasskeysBe\Service\WebAuthnService;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Log\LoggerInterface;
use RuntimeException;
use Throwable;
use TYPO3\CMS\Core\Authentication\AbstractUserAuthentication;
use TYPO3\CMS\Core\Authentication\Mfa\MfaProviderInterface;
use TYPO3\CMS\Core\Authentication\Mfa\MfaProviderPropertyManager;
use TYPO3\CMS\Core\Authentication\Mfa\MfaViewType;
use TYPO3\CMS\Core\Http\HtmlResponse;

use function in_array;
use function is_array;
use function is_numeric;
use function is_string;
use function mb_substr;
use function time;
use function trim;

/**
 * MFA provider "Passkey" on the passkeys a user already has.
 *
 * The provider keeps no credentials of its own: it uses the passkeys of the
 * passkey management, so one passkey both signs in and counts as the second
 * factor. Like the core TOTP provider it is active only after the user chose
 * it on an MFA page. Having a passkey alone therefore asks for no second
 * factor after a password login. Once chosen, the provider stays active until
 * it is deactivated, also when the user's last passkey is deleted or revoked:
 * a lost passkey then blocks the password login until the user signs in with
 * another provider or an administrator deactivates this one. Removing the
 * last passkey in the passkey management is refused while the provider is active,
 * whatever other MFA providers are active (PasskeyMfaChoice). So is removing
 * a passkey when no other passkey is known to pass the challenge, which always
 * requires user verification: a passkey whose stored user verification flag is
 * 0 cannot, an unknown flag counts as able.
 *
 * Setting it up confirms one of the user's passkeys, or registers the first
 * one. Verifying it asks one of the user's passkeys with user verification.
 * Deactivating it deletes the provider entry and keeps the passkeys.
 *
 * While MFA is pending the core answers AJAX routes with 401. The ceremony
 * therefore travels in the core form: handleRequest() has PasskeyMfaRenderer
 * render the options and a signed challenge token, MfaPasskey.js fills
 * hidden fields with the browser's answer, and the core controller posts
 * them to activate() or verify().
 *
 * isActive() reads the provider entry only. The core asks it before the group
 * data of the user is loaded, so group permissions and TSconfig are unknown at
 * that point, as they are for the core TOTP provider.
 */
final readonly class PasskeyMfaProvider implements MfaProviderInterface
{
    public const IDENTIFIER = 'passkey';

    public const FIELD_CREDENTIAL = 'nrPasskeyCredential';

    public const FIELD_CHALLENGE_TOKEN = 'nrPasskeyChallengeToken';

    public const FIELD_LABEL = 'nrPasskeyLabel';

    public const FIELD_DISCOVERABLE = 'nrPasskeyDiscoverable';

    private const MAX_ATTEMPTS = 3;

    /**
     * ChallengeService codes for an expired challenge token (1700000004) and
     * a nonce lock that could not be acquired (1700000007).
     */
    private const NOT_COUNTED_ERRORS = [1700000004, 1700000007];

    public function __construct(
        private WebAuthnService $webAuthnService,
        private PasskeyMfaUserReader $users,
        private PasskeyMfaRenderer $renderer,
        private LoggerInterface $logger,
    ) {}

    public function canProcess(ServerRequestInterface $request): bool
    {
        return $this->postedString($request, self::FIELD_CREDENTIAL) !== '' && $this->postedString($request, self::FIELD_CHALLENGE_TOKEN) !== '';
    }

    public function isActive(MfaProviderPropertyManager $propertyManager): bool
    {
        return (bool) $propertyManager->getProperty('active');
    }

    public function isLocked(MfaProviderPropertyManager $propertyManager): bool
    {
        $attempts = $propertyManager->getProperty('attempts', 0);

        return $propertyManager->hasProviderEntry() && is_numeric($attempts) && (int) $attempts >= self::MAX_ATTEMPTS;
    }

    public function verify(ServerRequestInterface $request, MfaProviderPropertyManager $propertyManager): bool
    {
        if (!$this->isActive($propertyManager) || $this->isLocked($propertyManager)) {
            return false;
        }

        $uid     = $this->users->uid($propertyManager->getUser());
        $outcome = $this->assertionOutcome($request, $uid);

        if ($outcome !== true) {
            if ($outcome === false) {
                $attempts = $propertyManager->getProperty('attempts', 0);
                $this->storeProperties(
                    $propertyManager,
                    ['attempts' => (is_numeric($attempts) ? (int) $attempts : 0) + 1],
                );
            }

            return false;
        }

        $this->storeProperties($propertyManager, ['attempts' => 0, 'lastUsed' => time()]);
        $this->logger->info('Passkey MFA verified', ['be_user_uid' => $uid]);

        return true;
    }

    /**
     * Whether the posted assertion verifies. Null when the failure says
     * nothing about the passkey, so that it costs no attempt towards the lock:
     * an expired challenge or a server fault.
     */
    private function assertionOutcome(ServerRequestInterface $request, int $uid): ?bool
    {
        try {
            return $this->webAuthnService->verifyAssertionResponse(
                responseJson: $this->postedString($request, self::FIELD_CREDENTIAL),
                challengeToken: $this->postedString($request, self::FIELD_CHALLENGE_TOKEN),
                beUserUid: $uid,
                purpose: AssertionPurpose::Mfa,
            )->userVerified;
        } catch (Throwable $e) {
            $this->logger->warning('Passkey MFA verification failed', ['be_user_uid' => $uid, 'exception' => $e::class]);

            return $e instanceof RuntimeException && !in_array($e->getCode(), self::NOT_COUNTED_ERRORS, true) ? false : null;
        }
    }

    /**
     * The core passes a string on TYPO3 12.4 and MfaViewType on 13.4 and
     * later, so the parameter stays untyped.
     *
     * @param MfaViewType|string $type
     */
    public function handleRequest(
        ServerRequestInterface $request,
        MfaProviderPropertyManager $propertyManager,
        $type,
    ): ResponseInterface {
        $view = match (true) {
            $type instanceof BackedEnum => (string) $type->value,
            is_string($type)            => $type,
            default                     => '',
        };

        return new HtmlResponse($this->renderer->render($view, $propertyManager->getUser()));
    }

    /**
     * A user who has a passkey confirms one of them, so the passkey list stays
     * one list. A user without a passkey registers the first one here. The
     * server decides which of the two applies, never the posted form.
     */
    public function activate(ServerRequestInterface $request, MfaProviderPropertyManager $propertyManager): bool
    {
        if ($this->isActive($propertyManager) || !$this->canProcess($request)) {
            return false;
        }

        $user = $propertyManager->getUser();
        $uid  = $this->users->uid($user);

        if (!$this->mayActivate($user, $uid)) {
            return false;
        }

        $activated = $this->users->passkeyCount($user) > 0 ? $this->confirmExistingPasskey($request, $uid) : $this->registerFirstPasskey($request, $user, $uid);

        return $activated && $this->storeProperties($propertyManager, ['active' => true, 'attempts' => 0]);
    }

    private function mayActivate(AbstractUserAuthentication $user, int $uid): bool
    {
        if ($uid === 0) {
            return false;
        }

        if ($this->users->isSwitchedTo($user)) {
            $this->logger->warning('Passkey MFA setup blocked in switch-user mode', ['be_user_uid' => $uid]);

            return false;
        }

        return true;
    }

    private function confirmExistingPasskey(ServerRequestInterface $request, int $uid): bool
    {
        try {
            $verified = $this->webAuthnService->verifyAssertionResponse(
                responseJson: $this->postedString($request, self::FIELD_CREDENTIAL),
                challengeToken: $this->postedString($request, self::FIELD_CHALLENGE_TOKEN),
                beUserUid: $uid,
                purpose: AssertionPurpose::Mfa,
            )->userVerified;
        } catch (Throwable $e) {
            $this->logger->warning('Passkey MFA setup failed', ['be_user_uid' => $uid, 'exception' => $e::class]);

            return false;
        }

        if ($verified) {
            $this->logger->info('Passkey chosen as MFA provider', ['be_user_uid' => $uid]);
        }

        return $verified;
    }

    private function registerFirstPasskey(
        ServerRequestInterface $request,
        AbstractUserAuthentication $user,
        int $uid,
    ): bool {
        $label = mb_substr(trim($this->postedString($request, self::FIELD_LABEL)), 0, 128);

        try {
            $source = $this->webAuthnService->verifyRegistrationResponse(
                responseJson: $this->postedString($request, self::FIELD_CREDENTIAL),
                challengeToken: $this->postedString($request, self::FIELD_CHALLENGE_TOKEN),
                beUserUid: $uid,
                username: $this->users->username($user),
                displayName: $this->users->displayName($user),
            );

            // verify() always requires user verification, so a passkey that
            // cannot give it would block the password login at once.
            if ($source->uvInitialized !== true) {
                $this->logger->warning(
                    'Passkey MFA setup refused a passkey without user verification',
                    ['be_user_uid' => $uid],
                );

                return false;
            }

            $credential = $this->webAuthnService->storeCredential(
                source: $source,
                beUserUid: $uid,
                label: $label !== '' ? $label : 'Passkey',
                discoverable: CredentialDiscoverability::fromClientExtensionResult($this->postedDiscoverable($request)),
            );
        } catch (DatabaseException|RuntimeException $e) {
            $this->logger->warning('Passkey MFA setup failed', ['be_user_uid' => $uid, 'exception' => $e::class]);

            return false;
        }

        $this->logger->info(
            'Passkey registered as MFA provider',
            ['be_user_uid' => $uid, 'credential_uid' => $credential->getUid()],
        );

        return true;
    }

    /**
     * The passkeys stay: they still sign the user in. Removing a passkey is the
     * job of the passkey management.
     */
    public function deactivate(ServerRequestInterface $request, MfaProviderPropertyManager $propertyManager): bool
    {
        if (!$this->isActive($propertyManager)) {
            return false;
        }

        return $propertyManager->deleteProviderEntry();
    }

    public function unlock(ServerRequestInterface $request, MfaProviderPropertyManager $propertyManager): bool
    {
        if (!$this->isLocked($propertyManager)) {
            return false;
        }

        return $propertyManager->updateProperties(['attempts' => 0]);
    }

    /**
     * Nothing to store here: the passkey list on the edit page saves each change
     * through its own AJAX routes and posts no field with the core form.
     * The core sets the default provider only after update() succeeds.
     */
    public function update(ServerRequestInterface $request, MfaProviderPropertyManager $propertyManager): bool
    {
        return $this->isActive($propertyManager);
    }

    /**
     * @param array<string, mixed> $properties
     */
    private function storeProperties(MfaProviderPropertyManager $propertyManager, array $properties): bool
    {
        return $propertyManager->hasProviderEntry() ? $propertyManager->updateProperties($properties) : $propertyManager->createProviderEntry($properties);
    }

    private function postedString(ServerRequestInterface $request, string $field): string
    {
        $body  = $request->getParsedBody();
        $value = is_array($body) ? $body[$field] ?? '' : '';

        return is_string($value) ? $value : '';
    }

    private function postedDiscoverable(ServerRequestInterface $request): ?bool
    {
        return match ($this->postedString($request, self::FIELD_DISCOVERABLE)) {
            'true'  => true,
            'false' => false,
            default => null,
        };
    }
}
