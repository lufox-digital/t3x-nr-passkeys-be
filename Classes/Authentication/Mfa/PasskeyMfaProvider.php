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
use Netresearch\NrPasskeysBe\Service\CredentialRepository;
use Netresearch\NrPasskeysBe\Service\ExtensionConfigurationService;
use Netresearch\NrPasskeysBe\Service\WebAuthnService;
use Netresearch\NrPasskeysBe\Utility\TranslationTrait;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Log\LoggerInterface;
use RuntimeException;
use Throwable;
use TYPO3\CMS\Backend\Routing\UriBuilder;
use TYPO3\CMS\Core\Authentication\AbstractUserAuthentication;
use TYPO3\CMS\Core\Authentication\BackendUserAuthentication;
use TYPO3\CMS\Core\Authentication\Mfa\MfaProviderInterface;
use TYPO3\CMS\Core\Authentication\Mfa\MfaProviderPropertyManager;
use TYPO3\CMS\Core\Authentication\Mfa\MfaViewType;
use TYPO3\CMS\Core\Http\HtmlResponse;
use TYPO3\CMS\Core\Page\PageRenderer;

use function htmlspecialchars;
use function in_array;
use function is_array;
use function is_numeric;
use function is_string;
use function mb_substr;
use function sprintf;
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
 * last passkey in the user settings is refused while the provider is active,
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
 * therefore travels in the core form: handleRequest() renders the options and
 * a signed challenge token, MfaPasskey.js fills hidden fields with the
 * browser's answer, and the core controller posts them to activate() or
 * verify().
 *
 * isActive() reads the provider entry only. The core asks it before the group
 * data of the user is loaded, so group permissions and TSconfig are unknown at
 * that point, as they are for the core TOTP provider.
 */
final readonly class PasskeyMfaProvider implements MfaProviderInterface
{
    use TranslationTrait;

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
        private CredentialRepository $credentialRepository,
        private ExtensionConfigurationService $configService,
        private PageRenderer $pageRenderer,
        private UriBuilder $uriBuilder,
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

        $uid = $this->userUid($propertyManager->getUser());

        try {
            $result = $this->webAuthnService->verifyAssertionResponse(
                responseJson: $this->postedString($request, self::FIELD_CREDENTIAL),
                challengeToken: $this->postedString($request, self::FIELD_CHALLENGE_TOKEN),
                beUserUid: $uid,
                purpose: AssertionPurpose::Mfa,
            );
            $verified = $result->userVerified;
        } catch (Throwable $e) {
            $this->logger->warning('Passkey MFA verification failed', ['be_user_uid' => $uid, 'exception' => $e::class]);

            // An expired challenge or a server fault says nothing about the
            // passkey, so it costs no attempt towards the lock.
            if (!$e instanceof RuntimeException || in_array($e->getCode(), self::NOT_COUNTED_ERRORS, true)) {
                return false;
            }

            $verified = false;
        }

        if (!$verified) {
            $attempts = $propertyManager->getProperty('attempts', 0);
            $this->storeProperties($propertyManager, ['attempts' => (is_numeric($attempts) ? (int) $attempts : 0) + 1]);

            return false;
        }

        $this->storeProperties($propertyManager, ['attempts' => 0, 'lastUsed' => time()]);
        $this->logger->info('Passkey MFA verified', ['be_user_uid' => $uid]);

        return true;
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
        $view = $type instanceof BackedEnum ? (string) $type->value : (is_string($type) ? $type : '');
        $user = $propertyManager->getUser();

        return new HtmlResponse(
            match ($view) {
                'setup' => $this->renderSetup($user),
                'edit'  => $this->renderEdit($user),
                default => $this->renderAuth($user),
            },
        );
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
        $uid  = $this->userUid($user);

        if ($uid === 0) {
            return false;
        }

        if ($this->isSwitchedTo($user)) {
            $this->logger->warning('Passkey MFA setup blocked in switch-user mode', ['be_user_uid' => $uid]);

            return false;
        }

        $activated = $this->passkeyCount($user) > 0 ? $this->confirmExistingPasskey($request, $uid) : $this->registerFirstPasskey($request, $user, $uid);

        return $activated && $this->storeProperties($propertyManager, ['active' => true, 'attempts' => 0]);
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
                username: $this->username($user),
                displayName: $this->displayName($user),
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
     * Nothing to change here: the passkeys are managed in the user settings.
     * The core sets the default provider only after update() succeeds.
     */
    public function update(ServerRequestInterface $request, MfaProviderPropertyManager $propertyManager): bool
    {
        return $this->isActive($propertyManager);
    }

    /**
     * The passkey management refuses passkey writes while an administrator
     * impersonates the user; a passkey registered here would sign in as that
     * user without a password.
     */
    private function isSwitchedTo(AbstractUserAuthentication $user): bool
    {
        return $user instanceof BackendUserAuthentication && $user->getOriginalUserIdWhenInSwitchUserMode() !== null;
    }

    private function renderSetup(AbstractUserAuthentication $user): string
    {
        if ($this->isSwitchedTo($user)) {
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

        if ($this->passkeyCount($user) > 0) {
            return $this->renderAssertion(
                $user,
                'confirm',
                $this->translate(
                    'mfa.setup.confirm',
                    'You already have a passkey. Select the button below and confirm with one of your passkeys. It then also counts as your second factor.',
                ),
            );
        }

        $uid = $this->userUid($user);

        try {
            $options = $this->webAuthnService->createRegistrationOptions(
                beUserUid: $uid,
                username: $this->username($user),
                displayName: $this->displayName($user),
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
            self::FIELD_LABEL,
            self::FIELD_CREDENTIAL,
            self::FIELD_CHALLENGE_TOKEN,
            self::FIELD_DISCOVERABLE,
        );
    }

    private function renderAuth(AbstractUserAuthentication $user): string
    {
        if ($this->passkeyCount($user) === 0) {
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
        $uid = $this->userUid($user);

        try {
            $options     = $this->webAuthnService->createAssertionOptions($this->username($user), $uid, AssertionPurpose::Mfa);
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
            self::FIELD_CREDENTIAL,
            self::FIELD_CHALLENGE_TOKEN,
        );
    }

    private function renderEdit(AbstractUserAuthentication $user): string
    {
        $count = $this->passkeyCount($user);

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

    private function passkeyCount(AbstractUserAuthentication $user): int
    {
        $uid = $this->userUid($user);

        return $uid > 0 ? $this->credentialRepository->countByBeUser($uid) : 0;
    }

    private function userUid(AbstractUserAuthentication $user): int
    {
        $uid = is_array($user->user) ? $user->user['uid'] ?? 0 : 0;

        return is_numeric($uid) ? (int) $uid : 0;
    }

    private function username(AbstractUserAuthentication $user): string
    {
        $name = is_array($user->user) ? $user->user['username'] ?? '' : '';

        return is_string($name) ? $name : '';
    }

    private function displayName(AbstractUserAuthentication $user): string
    {
        $realName = is_array($user->user) ? $user->user['realName'] ?? '' : '';

        return is_string($realName) && $realName !== '' ? $realName : $this->username($user);
    }

    private function escape(string $value): string
    {
        return htmlspecialchars($value, ENT_QUOTES | ENT_HTML5, 'UTF-8');
    }
}
