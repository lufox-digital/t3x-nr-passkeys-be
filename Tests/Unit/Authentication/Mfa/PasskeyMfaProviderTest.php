<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Tests\Unit\Authentication\Mfa;

use Exception;
use Netresearch\NrPasskeysBe\Authentication\Mfa\PasskeyMfaProvider;
use Netresearch\NrPasskeysBe\Authentication\Mfa\PasskeyMfaRenderer;
use Netresearch\NrPasskeysBe\Authentication\Mfa\PasskeyMfaUserReader;
use Netresearch\NrPasskeysBe\Configuration\ExtensionConfiguration;
use Netresearch\NrPasskeysBe\Domain\Dto\AssertionOptions;
use Netresearch\NrPasskeysBe\Domain\Dto\RegistrationOptions;
use Netresearch\NrPasskeysBe\Domain\Dto\VerifiedAssertion;
use Netresearch\NrPasskeysBe\Domain\Enum\AssertionPurpose;
use Netresearch\NrPasskeysBe\Domain\Enum\CredentialDiscoverability;
use Netresearch\NrPasskeysBe\Domain\Model\Credential;
use Netresearch\NrPasskeysBe\Service\CredentialRepository;
use Netresearch\NrPasskeysBe\Service\ExtensionConfigurationService;
use Netresearch\NrPasskeysBe\Service\WebAuthnService;
use Netresearch\NrPasskeysBe\Utility\PasskeyPanelInterface;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Log\NullLogger;
use RuntimeException;
use Throwable;
use TYPO3\CMS\Core\Authentication\BackendUserAuthentication;
use TYPO3\CMS\Core\Authentication\Mfa\MfaProviderPropertyManager;
use TYPO3\CMS\Core\Authentication\Mfa\MfaViewType;
use TYPO3\CMS\Core\Page\PageRenderer;
use Webauthn\CredentialRecord;
use Webauthn\PublicKeyCredentialCreationOptions;
use Webauthn\PublicKeyCredentialRequestOptions;
use Webauthn\PublicKeyCredentialRpEntity;
use Webauthn\PublicKeyCredentialUserEntity;

use function enum_exists;
use function random_bytes;

#[CoversClass(PasskeyMfaProvider::class)]
#[CoversClass(PasskeyMfaRenderer::class)]
#[CoversClass(PasskeyMfaUserReader::class)]
final class PasskeyMfaProviderTest extends TestCase
{
    private const USER_UID = 7;

    private function subject(
        ?WebAuthnService $webAuthnService = null,
        ?CredentialRepository $credentialRepository = null,
        ?PageRenderer $pageRenderer = null,
        ?PasskeyPanelInterface $panel = null,
    ): PasskeyMfaProvider {
        $configService = $this->createStub(ExtensionConfigurationService::class);
        $configService
            ->method('getConfiguration')
            ->willReturn(new ExtensionConfiguration(challengeTtlSeconds: 90));

        $webAuthnService ??= $this->createStub(WebAuthnService::class);
        $users = new PasskeyMfaUserReader($credentialRepository ?? $this->createStub(CredentialRepository::class));

        return new PasskeyMfaProvider(
            $webAuthnService,
            $users,
            new PasskeyMfaRenderer(
                $webAuthnService,
                $users,
                $configService,
                $pageRenderer ?? $this->createStub(PageRenderer::class),
                $panel ?? $this->createStub(PasskeyPanelInterface::class),
                new NullLogger(),
            ),
            new NullLogger(),
        );
    }

    /**
     * @param int<0, max> $count
     */
    private function repositoryCounting(int $count): CredentialRepository
    {
        $repository = $this->createStub(CredentialRepository::class);
        $repository
            ->method('countByBeUser')
            ->willReturn($count);

        return $repository;
    }

    /**
     * @param array<string, mixed> $properties
     */
    private function propertyManager(
        array $properties = [],
        bool $hasEntry = false,
        int $uid = self::USER_UID,
    ): MfaProviderPropertyManager {
        return $this->configure($this->createStub(MfaProviderPropertyManager::class), $properties, $hasEntry, $uid);
    }

    /**
     * @param array<string, mixed> $properties
     */
    private function propertyManagerMock(
        array $properties = [],
        bool $hasEntry = false,
    ): MfaProviderPropertyManager&MockObject {
        $manager = $this->createMock(MfaProviderPropertyManager::class);
        $this->configure($manager, $properties, $hasEntry, self::USER_UID);

        return $manager;
    }

    /**
     * @template T of MfaProviderPropertyManager
     *
     * @param T                    $manager
     * @param array<string, mixed> $properties
     *
     * @return T
     */
    private function configure(
        MfaProviderPropertyManager $manager,
        array $properties,
        bool $hasEntry,
        int $uid,
    ): MfaProviderPropertyManager {
        $user       = $this->createStub(BackendUserAuthentication::class);
        $user->user = ['uid' => $uid, 'username' => 'editor', 'realName' => 'Eddie Editor'];
        $manager
            ->method('getUser')
            ->willReturn($user);
        $manager
            ->method('hasProviderEntry')
            ->willReturn($hasEntry);
        $manager
            ->method('getProperty')
            ->willReturnCallback(
                static fn (string $key, mixed $default = null): mixed => $properties[$key] ?? $default,
            );

        return $manager;
    }

    /**
     * @param array<string, string> $body
     */
    private function request(array $body = []): ServerRequestInterface
    {
        $request = $this->createStub(ServerRequestInterface::class);
        $request
            ->method('getParsedBody')
            ->willReturn($body);

        return $request;
    }

    /**
     * @return array<string, string>
     */
    private function ceremony(): array
    {
        return [PasskeyMfaProvider::FIELD_CREDENTIAL => '{"id":"abc"}', PasskeyMfaProvider::FIELD_CHALLENGE_TOKEN => 'token'];
    }

    private function verified(bool $userVerified): VerifiedAssertion
    {
        return new VerifiedAssertion(
            new Credential(beUser: self::USER_UID),
            $this->createStub(CredentialRecord::class),
            $userVerified,
        );
    }

    #[Test]
    public function aChosenProviderIsActiveWithoutCountingPasskeys(): void
    {
        $repository = $this->createMock(CredentialRepository::class);
        $repository
            ->expects(self::never())
            ->method('countByBeUser');

        self::assertTrue(
            $this
                ->subject(credentialRepository: $repository)
                ->isActive(
                    $this->propertyManager(['active' => true], hasEntry: true),
                ),
        );
    }

    /**
     * Registering a passkey in the user settings does not make it the second
     * factor: a password login stays without MFA until the user chooses it.
     */
    #[Test]
    public function aPasskeyAloneLeavesTheProviderInactive(): void
    {
        self::assertFalse(
            $this
                ->subject(credentialRepository: $this->repositoryCounting(1))
                ->isActive($this->propertyManager()),
        );
    }

    #[Test]
    public function aChosenProviderStaysActiveWithoutPasskey(): void
    {
        self::assertTrue(
            $this
                ->subject(credentialRepository: $this->repositoryCounting(0))
                ->isActive(
                    $this->propertyManager(['active' => true], hasEntry: true),
                ),
        );
    }

    #[Test]
    public function onlyARequestWithCredentialAndTokenCanBeProcessed(): void
    {
        $subject = $this->subject();

        self::assertTrue($subject->canProcess($this->request($this->ceremony())));
        self::assertFalse($subject->canProcess($this->request([PasskeyMfaProvider::FIELD_CREDENTIAL => '{}'])));
        self::assertFalse($subject->canProcess($this->request([PasskeyMfaProvider::FIELD_CHALLENGE_TOKEN => 'token'])));
        self::assertFalse($subject->canProcess($this->request()));
    }

    #[Test]
    public function theProviderLocksAfterThreeFailedAttempts(): void
    {
        $subject = $this->subject();

        self::assertFalse($subject->isLocked($this->propertyManager(['attempts' => 2], hasEntry: true)));
        self::assertTrue($subject->isLocked($this->propertyManager(['attempts' => 3], hasEntry: true)));
        self::assertFalse($subject->isLocked($this->propertyManager(['attempts' => 3])));
    }

    #[Test]
    public function aUserVerifiedAssertionPassesAndResetsTheAttempts(): void
    {
        $webAuthn = $this->createMock(WebAuthnService::class);
        $webAuthn
            ->expects(self::once())
            ->method('verifyAssertionResponse')
            ->with(
                '{"id":"abc"}',
                'token',
                self::USER_UID,
                AssertionPurpose::Mfa,
            )
            ->willReturn($this->verified(true));
        $manager = $this->propertyManagerMock(['active' => true, 'attempts' => 1], hasEntry: true);
        $manager
            ->expects(self::once())
            ->method('updateProperties')
            ->with(
                self::callback(
                    static fn (array $properties): bool => $properties['attempts'] === 0 && isset($properties['lastUsed']),
                ),
            )
            ->willReturn(true);

        self::assertTrue(
            $this
                ->subject($webAuthn, $this->repositoryCounting(1))
                ->verify($this->request($this->ceremony()), $manager),
        );
    }

    #[Test]
    public function anAssertionWithoutUserVerificationCountsAsAFailedAttempt(): void
    {
        $webAuthn = $this->createStub(WebAuthnService::class);
        $webAuthn
            ->method('verifyAssertionResponse')
            ->willReturn($this->verified(false));
        $manager = $this->propertyManagerMock(['active' => true, 'attempts' => 1], hasEntry: true);
        $manager
            ->expects(self::once())
            ->method('updateProperties')
            ->with(['attempts' => 2])
            ->willReturn(true);

        self::assertFalse(
            $this
                ->subject($webAuthn, $this->repositoryCounting(1))
                ->verify($this->request($this->ceremony()), $manager),
        );
    }

    /**
     * An expired challenge or a server fault says nothing about the passkey.
     */
    #[Test]
    #[DataProvider('uncountedFailures')]
    public function aFailureOutsideThePasskeyCostsNoAttempt(Throwable $failure): void
    {
        $webAuthn = $this->createStub(WebAuthnService::class);
        $webAuthn
            ->method('verifyAssertionResponse')
            ->willThrowException($failure);
        $manager = $this->propertyManagerMock(['active' => true, 'attempts' => 2], hasEntry: true);
        $manager
            ->expects(self::never())
            ->method('updateProperties');

        self::assertFalse(
            $this
                ->subject($webAuthn, $this->repositoryCounting(1))
                ->verify($this->request($this->ceremony()), $manager),
        );
    }

    /**
     * @return iterable<string, array{Throwable}>
     */
    public static function uncountedFailures(): iterable
    {
        yield 'expired challenge' => [new RuntimeException('Challenge token expired', 1700000004)];

        yield 'nonce lock' => [new RuntimeException('Failed to acquire nonce lock', 1700000007)];

        yield 'database' => [new Exception('Connection lost')];
    }

    #[Test]
    public function aRefusedAssertionCountsAsAFailedAttempt(): void
    {
        $webAuthn = $this->createStub(WebAuthnService::class);
        $webAuthn
            ->method('verifyAssertionResponse')
            ->willThrowException(
                new RuntimeException('Challenge token signature invalid', 1700000003),
            );
        $manager = $this->propertyManagerMock(['active' => true], hasEntry: true);
        $manager
            ->expects(self::once())
            ->method('updateProperties')
            ->with(['attempts' => 1])
            ->willReturn(true);

        self::assertFalse(
            $this
                ->subject($webAuthn, $this->repositoryCounting(1))
                ->verify($this->request($this->ceremony()), $manager),
        );
    }

    #[Test]
    public function aLockedProviderIsNotAsked(): void
    {
        $webAuthn = $this->createMock(WebAuthnService::class);
        $webAuthn
            ->expects(self::never())
            ->method('verifyAssertionResponse');

        self::assertFalse(
            $this
                ->subject($webAuthn, $this->repositoryCounting(1))
                ->verify(
                    $this->request($this->ceremony()),
                    $this->propertyManager(['active' => true, 'attempts' => 3], hasEntry: true),
                ),
        );
    }

    #[Test]
    public function aPasskeyNotChosenAsSecondFactorIsNotAsked(): void
    {
        $webAuthn = $this->createMock(WebAuthnService::class);
        $webAuthn
            ->expects(self::never())
            ->method('verifyAssertionResponse');

        self::assertFalse(
            $this
                ->subject($webAuthn, $this->repositoryCounting(1))
                ->verify(
                    $this->request($this->ceremony()),
                    $this->propertyManager(),
                ),
        );
    }

    #[Test]
    public function activationRegistersTheFirstPasskeyOfTheUser(): void
    {
        $record                = $this->createStub(CredentialRecord::class);
        $record->uvInitialized = true;
        $webAuthn              = $this->createMock(WebAuthnService::class);
        $webAuthn
            ->expects(self::once())
            ->method('verifyRegistrationResponse')
            ->with(
                '{"id":"abc"}',
                'token',
                self::USER_UID,
                'editor',
                'Eddie Editor',
            )
            ->willReturn($record);
        $webAuthn
            ->expects(self::once())
            ->method('storeCredential')
            ->with(
                $record,
                self::USER_UID,
                'Laptop',
                CredentialDiscoverability::Discoverable,
            )
            ->willReturn(new Credential(uid: 11, beUser: self::USER_UID));
        $manager = $this->propertyManagerMock();
        $manager
            ->expects(self::once())
            ->method('createProviderEntry')
            ->with(['active' => true, 'attempts' => 0])
            ->willReturn(
                true,
            );

        self::assertTrue(
            $this
                ->subject($webAuthn, $this->repositoryCounting(0))
                ->activate(
                    $this->request(
                        $this->ceremony() + [PasskeyMfaProvider::FIELD_LABEL => ' Laptop ', PasskeyMfaProvider::FIELD_DISCOVERABLE => 'true'],
                    ),
                    $manager,
                ),
        );
    }

    /**
     * The challenge always requires user verification, so a passkey without it
     * would block the next password login.
     */
    #[Test]
    public function activationRefusesANewPasskeyWithoutUserVerification(): void
    {
        $record                = $this->createStub(CredentialRecord::class);
        $record->uvInitialized = false;
        $webAuthn              = $this->createMock(WebAuthnService::class);
        $webAuthn
            ->method('verifyRegistrationResponse')
            ->willReturn($record);
        $webAuthn
            ->expects(self::never())
            ->method('storeCredential');
        $manager = $this->propertyManagerMock();
        $manager
            ->expects(self::never())
            ->method('createProviderEntry');

        self::assertFalse(
            $this
                ->subject($webAuthn, $this->repositoryCounting(0))
                ->activate(
                    $this->request($this->ceremony()),
                    $manager,
                ),
        );
    }

    /**
     * An administrator who impersonates the user must not plant a passkey that
     * signs in as that user.
     */
    #[Test]
    #[TestWith([0])]
    #[TestWith([1])]
    public function activationIsRefusedInSwitchUserMode(int $passkeys): void
    {
        $user       = $this->createStub(BackendUserAuthentication::class);
        $user->user = ['uid' => self::USER_UID, 'username' => 'editor', 'realName' => 'Eddie Editor'];
        $user
            ->method('getOriginalUserIdWhenInSwitchUserMode')
            ->willReturn(1);
        $manager = $this->createMock(MfaProviderPropertyManager::class);
        $manager
            ->method('getUser')
            ->willReturn($user);
        $manager
            ->expects(self::never())
            ->method('createProviderEntry');
        $webAuthn = $this->createMock(WebAuthnService::class);
        $webAuthn
            ->expects(self::never())
            ->method('verifyRegistrationResponse');
        $webAuthn
            ->expects(self::never())
            ->method('verifyAssertionResponse');

        self::assertFalse(
            $this
                ->subject($webAuthn, $this->repositoryCounting($passkeys))
                ->activate(
                    $this->request($this->ceremony()),
                    $manager,
                ),
        );
    }

    /**
     * The core sets the default provider only after update() succeeds.
     */
    #[Test]
    #[TestWith([true])]
    #[TestWith([false])]
    public function updateSucceedsForAnActiveProvider(bool $active): void
    {
        self::assertSame(
            $active,
            $this
                ->subject()
                ->update(
                    $this->request(['defaultProvider' => '1']),
                    $this->propertyManager(['active' => $active], hasEntry: $active),
                ),
        );
    }

    /**
     * One passkey list: a user who has a passkey confirms it and registers no
     * second one.
     */
    #[Test]
    public function activationConfirmsAnExistingPasskeyWithUserVerification(): void
    {
        $webAuthn = $this->createMock(WebAuthnService::class);
        $webAuthn
            ->expects(self::once())
            ->method('verifyAssertionResponse')
            ->with(
                '{"id":"abc"}',
                'token',
                self::USER_UID,
                AssertionPurpose::Mfa,
            )
            ->willReturn($this->verified(true));
        $webAuthn
            ->expects(self::never())
            ->method('verifyRegistrationResponse');
        $manager = $this->propertyManagerMock();
        $manager
            ->expects(self::once())
            ->method('createProviderEntry')
            ->with(['active' => true, 'attempts' => 0])
            ->willReturn(
                true,
            );

        self::assertTrue(
            $this
                ->subject($webAuthn, $this->repositoryCounting(2))
                ->activate(
                    $this->request($this->ceremony()),
                    $manager,
                ),
        );
    }

    #[Test]
    public function confirmingWithoutUserVerificationActivatesNothing(): void
    {
        $webAuthn = $this->createStub(WebAuthnService::class);
        $webAuthn
            ->method('verifyAssertionResponse')
            ->willReturn($this->verified(false));
        $manager = $this->propertyManagerMock();
        $manager
            ->expects(self::never())
            ->method('createProviderEntry');

        self::assertFalse(
            $this
                ->subject($webAuthn, $this->repositoryCounting(1))
                ->activate(
                    $this->request($this->ceremony()),
                    $manager,
                ),
        );
    }

    #[Test]
    public function anActiveProviderIsNotActivatedAgain(): void
    {
        $webAuthn = $this->createMock(WebAuthnService::class);
        $webAuthn
            ->expects(self::never())
            ->method('verifyAssertionResponse');

        self::assertFalse(
            $this
                ->subject($webAuthn, $this->repositoryCounting(1))
                ->activate(
                    $this->request($this->ceremony()),
                    $this->propertyManager(['active' => true], hasEntry: true),
                ),
        );
    }

    #[Test]
    public function aRefusedRegistrationActivatesNothing(): void
    {
        $webAuthn = $this->createMock(WebAuthnService::class);
        $webAuthn
            ->method('verifyRegistrationResponse')
            ->willThrowException(new RuntimeException('Registration failed'));
        $webAuthn
            ->expects(self::never())
            ->method('storeCredential');
        $manager = $this->propertyManagerMock();
        $manager
            ->expects(self::never())
            ->method('createProviderEntry');

        self::assertFalse(
            $this
                ->subject($webAuthn, $this->repositoryCounting(0))
                ->activate(
                    $this->request($this->ceremony()),
                    $manager,
                ),
        );
    }

    #[Test]
    public function activationWithoutCeremonyIsRefused(): void
    {
        $webAuthn = $this->createMock(WebAuthnService::class);
        $webAuthn
            ->expects(self::never())
            ->method('verifyRegistrationResponse');

        self::assertFalse($this
            ->subject($webAuthn)
            ->activate($this->request(), $this->propertyManager()));
    }

    #[Test]
    public function deactivationDeletesTheProviderEntryAndKeepsThePasskeys(): void
    {
        $repository = $this->createMock(CredentialRepository::class);
        $repository
            ->method('countByBeUser')
            ->willReturn(1);
        $repository
            ->expects(self::never())
            ->method('delete');
        $manager = $this->propertyManagerMock(['active' => true], hasEntry: true);
        $manager
            ->expects(self::once())
            ->method('deleteProviderEntry')
            ->willReturn(true);
        $subject = $this->subject(credentialRepository: $repository);

        self::assertTrue($subject->deactivate($this->request(), $manager));
        self::assertFalse($subject->deactivate($this->request(), $this->propertyManager()));
        self::assertFalse($subject->update($this->request(), $this->propertyManager()));
    }

    #[Test]
    public function unlockResetsTheAttemptsOfALockedProvider(): void
    {
        $locked = $this->propertyManagerMock(['attempts' => 3], hasEntry: true);
        $locked
            ->expects(self::once())
            ->method('updateProperties')
            ->with(['attempts' => 0])
            ->willReturn(true);
        $subject = $this->subject();

        self::assertTrue($subject->unlock($this->request(), $locked));
        self::assertFalse($subject->unlock($this->request(), $this->propertyManager(['attempts' => 1], hasEntry: true)));
    }

    /**
     * TYPO3 12.4 passes the view type as a string, 13.4 and later as enum.
     *
     * @return iterable<string, array{mixed}>
     */
    public static function setupViewTypes(): iterable
    {
        yield 'string (TYPO3 12.4)' => ['setup'];

        if (enum_exists(MfaViewType::class)) {
            yield 'enum (TYPO3 13.4 and later)' => [MfaViewType::SETUP];
        }
    }

    #[Test]
    #[DataProvider('setupViewTypes')]
    public function theSetupViewCarriesTheRegistrationCeremony(mixed $type): void
    {
        $rp       = PublicKeyCredentialRpEntity::create(name: 'TYPO3', id: 'example.com');
        $user     = PublicKeyCredentialUserEntity::create(name: 'editor', id: 'handle', displayName: 'Eddie Editor');
        $options  = PublicKeyCredentialCreationOptions::create(rp: $rp, user: $user, challenge: random_bytes(32));
        $webAuthn = $this->createMock(WebAuthnService::class);
        $webAuthn
            ->expects(self::once())
            ->method('createRegistrationOptions')
            ->with(
                self::USER_UID,
                'editor',
                'Eddie Editor',
            )
            ->willReturn(new RegistrationOptions(options: $options, challengeToken: 'reg"token'));
        $webAuthn
            ->method('serializeCreationOptions')
            ->willReturn('{"challenge":"<x>"}');
        $renderer = $this->createMock(PageRenderer::class);
        $renderer
            ->expects(self::once())
            ->method('loadJavaScriptModule')
            ->with(
                '@netresearch/nr-passkeys-be/MfaPasskey.js',
            );

        $html = (string) $this
            ->subject($webAuthn, $this->repositoryCounting(0), $renderer)
            ->handleRequest(
                $this->request(),
                $this->propertyManager(),
                $type,
            )
            ->getBody();

        self::assertStringContainsString('data-nr-passkey-mfa="setup"', $html);
        self::assertStringContainsString('data-options="{&quot;challenge&quot;:&quot;&lt;x&gt;&quot;}"', $html);
        self::assertStringContainsString('data-challenge-token="reg&quot;token"', $html);
        self::assertStringContainsString('data-challenge-ttl="90"', $html);
        self::assertStringContainsString('name="' . PasskeyMfaProvider::FIELD_CREDENTIAL . '"', $html);
        self::assertStringContainsString('name="' . PasskeyMfaProvider::FIELD_DISCOVERABLE . '"', $html);
    }

    #[Test]
    public function theSetupViewOfAUserWithAPasskeyAsksToConfirmIt(): void
    {
        $options  = PublicKeyCredentialRequestOptions::create(challenge: random_bytes(32), rpId: 'example.com');
        $webAuthn = $this->createMock(WebAuthnService::class);
        $webAuthn
            ->expects(self::once())
            ->method('createAssertionOptions')
            ->with(
                'editor',
                self::USER_UID,
                AssertionPurpose::Mfa,
            )
            ->willReturn(new AssertionOptions(options: $options, challengeToken: 'confirm-token'));
        $webAuthn
            ->expects(self::never())
            ->method('createRegistrationOptions');
        $webAuthn
            ->method('serializeRequestOptions')
            ->willReturn('{"challenge":"abc"}');

        $html = (string) $this
            ->subject($webAuthn, $this->repositoryCounting(1))
            ->handleRequest(
                $this->request(),
                $this->propertyManager(),
                'setup',
            )
            ->getBody();

        self::assertStringContainsString('data-nr-passkey-mfa="confirm"', $html);
        self::assertStringContainsString('You already have a passkey.', $html);
        self::assertStringNotContainsString(PasskeyMfaProvider::FIELD_LABEL, $html);
    }

    #[Test]
    #[TestWith([0])]
    #[TestWith([1])]
    public function theSetupViewInSwitchUserModeStartsNoCeremony(int $passkeys): void
    {
        $user       = $this->createStub(BackendUserAuthentication::class);
        $user->user = ['uid' => self::USER_UID, 'username' => 'editor', 'realName' => 'Eddie Editor'];
        $user
            ->method('getOriginalUserIdWhenInSwitchUserMode')
            ->willReturn(1);
        $manager = $this->createStub(MfaProviderPropertyManager::class);
        $manager
            ->method('getUser')
            ->willReturn($user);
        $webAuthn = $this->createMock(WebAuthnService::class);
        $webAuthn
            ->expects(self::never())
            ->method('createRegistrationOptions');
        $webAuthn
            ->expects(self::never())
            ->method('createAssertionOptions');

        $html = (string) $this
            ->subject($webAuthn, $this->repositoryCounting($passkeys))
            ->handleRequest(
                $this->request(),
                $manager,
                'setup',
            )
            ->getBody();

        self::assertStringContainsString('A passkey cannot be set up for a user you switched to.', $html);
        self::assertStringNotContainsString('data-nr-passkey-mfa', $html);
    }

    #[Test]
    public function theAuthViewOfAUserWithoutPasskeyAsksForAnotherMethod(): void
    {
        $webAuthn = $this->createMock(WebAuthnService::class);
        $webAuthn
            ->expects(self::never())
            ->method('createAssertionOptions');
        $renderer = $this->createMock(PageRenderer::class);
        $renderer
            ->expects(self::once())
            ->method('loadJavaScriptModule')
            ->with(
                '@netresearch/nr-passkeys-be/MfaPasskey.js',
            );

        $html = (string) $this
            ->subject($webAuthn, $this->repositoryCounting(0), $renderer)
            ->handleRequest(
                $this->request(),
                $this->propertyManager(['active' => true], hasEntry: true),
                'auth',
            )
            ->getBody();

        // The core logs the user off when the form posts no passkey, so the
        // script keeps the Verify button from posting.
        self::assertStringContainsString('You have no passkey left.', $html);
        self::assertStringContainsString('data-nr-passkey-mfa="blocked"', $html);
        self::assertStringNotContainsString(PasskeyMfaProvider::FIELD_CREDENTIAL, $html);
    }

    #[Test]
    public function theAuthViewAsksForAPasskeyOfTheUserForTheMfaChallenge(): void
    {
        $options  = PublicKeyCredentialRequestOptions::create(challenge: random_bytes(32), rpId: 'example.com');
        $webAuthn = $this->createMock(WebAuthnService::class);
        $webAuthn
            ->expects(self::once())
            ->method('createAssertionOptions')
            ->with(
                'editor',
                self::USER_UID,
                AssertionPurpose::Mfa,
            )
            ->willReturn(new AssertionOptions(options: $options, challengeToken: 'auth-token'));
        $webAuthn
            ->method('serializeRequestOptions')
            ->willReturn('{"challenge":"abc"}');

        $html = (string) $this
            ->subject($webAuthn, $this->repositoryCounting(1))
            ->handleRequest(
                $this->request(),
                $this->propertyManager(),
                'auth',
            )
            ->getBody();

        self::assertStringContainsString('data-nr-passkey-mfa="auth"', $html);
        self::assertStringContainsString('data-challenge-token="auth-token"', $html);
        self::assertStringNotContainsString(PasskeyMfaProvider::FIELD_LABEL, $html);
    }

    #[Test]
    public function withoutOptionsTheViewSaysPasskeysAreUnavailable(): void
    {
        $webAuthn = $this->createStub(WebAuthnService::class);
        $webAuthn
            ->method('createAssertionOptions')
            ->willThrowException(new RuntimeException('no encryption key'));
        $renderer = $this->createMock(PageRenderer::class);
        $renderer
            ->expects(self::once())
            ->method('loadJavaScriptModule')
            ->with(
                '@netresearch/nr-passkeys-be/MfaPasskey.js',
            );

        $html = (string) $this
            ->subject($webAuthn, $this->repositoryCounting(1), $renderer)
            ->handleRequest(
                $this->request(),
                $this->propertyManager(),
                'auth',
            )
            ->getBody();

        self::assertStringContainsString('alert-danger', $html);
        self::assertStringContainsString('data-nr-passkey-mfa="blocked"', $html);
        self::assertStringNotContainsString('data-challenge-token', $html);
    }

    #[Test]
    public function withoutRegistrationOptionsTheSetupViewSaysPasskeysAreUnavailable(): void
    {
        $webAuthn = $this->createStub(WebAuthnService::class);
        $webAuthn
            ->method('createRegistrationOptions')
            ->willThrowException(new RuntimeException('no encryption key'));

        $html = (string) $this
            ->subject($webAuthn, $this->repositoryCounting(0))
            ->handleRequest(
                $this->request(),
                $this->propertyManager(),
                'setup',
            )
            ->getBody();

        self::assertStringContainsString('alert-danger', $html);
        self::assertStringNotContainsString('data-nr-passkey-mfa', $html);
    }

    #[Test]
    public function activationWithoutAUserUidIsRefused(): void
    {
        $webAuthn = $this->createMock(WebAuthnService::class);
        $webAuthn
            ->expects(self::never())
            ->method('verifyRegistrationResponse');

        self::assertFalse(
            $this
                ->subject($webAuthn, $this->repositoryCounting(0))
                ->activate(
                    $this->request($this->ceremony()),
                    $this->propertyManager(uid: 0),
                ),
        );
    }

    #[Test]
    public function aFailedConfirmationActivatesNothing(): void
    {
        $webAuthn = $this->createStub(WebAuthnService::class);
        $webAuthn
            ->method('verifyAssertionResponse')
            ->willThrowException(
                new RuntimeException('Assertion verification failed', 1700000035),
            );
        $manager = $this->propertyManagerMock();
        $manager
            ->expects(self::never())
            ->method('createProviderEntry');

        self::assertFalse(
            $this
                ->subject($webAuthn, $this->repositoryCounting(1))
                ->activate(
                    $this->request($this->ceremony()),
                    $manager,
                ),
        );
    }

    #[Test]
    public function aPasskeyReportedAsNotDiscoverableIsStoredSo(): void
    {
        $record                = $this->createStub(CredentialRecord::class);
        $record->uvInitialized = true;
        $webAuthn              = $this->createMock(WebAuthnService::class);
        $webAuthn
            ->method('verifyRegistrationResponse')
            ->willReturn($record);
        $webAuthn
            ->expects(self::once())
            ->method('storeCredential')
            ->with(
                $record,
                self::USER_UID,
                'Passkey',
                CredentialDiscoverability::NotDiscoverable,
            )
            ->willReturn(new Credential(uid: 12, beUser: self::USER_UID));
        $manager = $this->propertyManagerMock();
        $manager
            ->expects(self::once())
            ->method('createProviderEntry')
            ->willReturn(true);

        self::assertTrue(
            $this
                ->subject($webAuthn, $this->repositoryCounting(0))
                ->activate(
                    $this->request($this->ceremony() + [PasskeyMfaProvider::FIELD_DISCOVERABLE => 'false']),
                    $manager,
                ),
        );
    }

    /**
     * The passkey management belongs to a user who has passed the login, so an
     * unknown view type must never show it.
     */
    #[Test]
    public function anUnknownViewTypeAnswersTheLoginChallenge(): void
    {
        $panel = $this->createMock(PasskeyPanelInterface::class);
        $panel
            ->expects(self::never())
            ->method('renderForMfaPage');

        $html = (string) $this
            ->subject(credentialRepository: $this->repositoryCounting(0), panel: $panel)
            ->handleRequest(
                $this->request(),
                $this->propertyManager(['active' => true], hasEntry: true),
                null,
            )
            ->getBody();

        self::assertStringContainsString('data-nr-passkey-mfa="blocked"', $html);
    }

    #[Test]
    public function theEditViewIsThePasskeyManagementPanel(): void
    {
        $panel = $this->createStub(PasskeyPanelInterface::class);
        $panel
            ->method('renderForMfaPage')
            ->willReturn('<div>panel</div>');

        $html = (string) $this
            ->subject(panel: $panel)
            ->handleRequest($this->request(), $this->propertyManager(), 'edit')
            ->getBody();

        self::assertSame('<div>panel</div>', $html);
    }
}
