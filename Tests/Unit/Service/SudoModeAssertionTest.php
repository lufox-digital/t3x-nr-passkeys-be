<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Tests\Unit\Service;

use CBOR\ByteStringObject;
use CBOR\MapObject;
use CBOR\NegativeIntegerObject;
use CBOR\UnsignedIntegerObject;
use Netresearch\NrPasskeysBe\Domain\Dto\AssertionOptions;
use Netresearch\NrPasskeysBe\Domain\Enum\AssertionPurpose;
use Netresearch\NrPasskeysBe\Domain\Enum\UserVerificationState;
use Netresearch\NrPasskeysBe\Domain\Model\Credential;
use Netresearch\NrPasskeysBe\Service\AssertionService;
use Netresearch\NrPasskeysBe\Service\AttestationService;
use Netresearch\NrPasskeysBe\Service\ChallengeService;
use Netresearch\NrPasskeysBe\Service\ConsumedTokenStore;
use Netresearch\NrPasskeysBe\Service\CredentialRepository;
use Netresearch\NrPasskeysBe\Service\ExtensionConfigurationService;
use Netresearch\NrPasskeysBe\Service\WebAuthnCeremonyFactory;
use Netresearch\NrPasskeysBe\Service\WebAuthnService;
use OpenSSLAsymmetricKey;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Psr\Log\AbstractLogger;
use Psr\Log\NullLogger;
use RuntimeException;
use Stringable;
use TYPO3\CMS\Core\Cache\Frontend\FrontendInterface;
use TYPO3\CMS\Core\Configuration\ExtensionConfiguration;
use TYPO3\CMS\Core\Locking\LockFactory;
use TYPO3\CMS\Core\Locking\LockingStrategyInterface;
use TYPO3\CMS\Core\Utility\GeneralUtility;

use function base64_encode;
use function chr;
use function hash;
use function json_encode;
use function openssl_pkey_get_details;
use function openssl_pkey_new;
use function openssl_sign;
use function pack;
use function rtrim;
use function str_pad;
use function strtr;

/**
 * Runs the sudo mode ceremony with a software authenticator against the real
 * challenge, configuration and WebAuthn services.
 */
#[CoversClass(AssertionService::class)]
#[CoversClass(WebAuthnService::class)]
#[CoversClass(AssertionPurpose::class)]
final class SudoModeAssertionTest extends TestCase
{
    private const USER_UID = 7;

    private const CREDENTIAL_ID = 'credential-of-the-editor';

    private const USER_PRESENT = 0x1;

    private const USER_PRESENT_AND_VERIFIED = 0x5;

    private OpenSSLAsymmetricKey $key;

    /** @var list<string> */
    private array $infoMessages = [];

    protected function setUp(): void
    {
        parent::setUp();
        $GLOBALS['TYPO3_CONF_VARS']['SYS']['encryptionKey'] = 'test-encryption-key-that-is-long-enough-for-hmac';

        $key = openssl_pkey_new(['curve_name' => 'prime256v1', 'private_key_type' => OPENSSL_KEYTYPE_EC]);
        self::assertInstanceOf(OpenSSLAsymmetricKey::class, $key);
        $this->key = $key;

        $store = $this->createStub(ConsumedTokenStore::class);
        $store
            ->method('claim')
            ->willReturn(true);

        // One instance per verified challenge token; one test verifies two.
        GeneralUtility::addInstance(ConsumedTokenStore::class, $store);
        GeneralUtility::addInstance(ConsumedTokenStore::class, $store);
    }

    protected function tearDown(): void
    {
        GeneralUtility::purgeInstances();
        unset($GLOBALS['TYPO3_CONF_VARS']);
        parent::tearDown();
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function configuredUserVerification(): iterable
    {
        yield 'required' => ['required'];

        yield 'preferred' => ['preferred'];

        yield 'discouraged' => ['discouraged'];
    }

    #[Test]
    #[DataProvider('configuredUserVerification')]
    public function sudoModeAlwaysRequiresUserVerification(string $configured): void
    {
        $subject = $this->subject(['userVerification' => $configured]);

        self::assertSame(
            'required',
            $subject->createAssertionOptions('editor', self::USER_UID, AssertionPurpose::SudoMode)->options->userVerification,
        );
        self::assertSame(
            'required',
            $subject->createAssertionOptions('editor', self::USER_UID, AssertionPurpose::Mfa)->options->userVerification,
        );
        self::assertSame(
            $configured,
            $subject->createAssertionOptions('editor', self::USER_UID)->options->userVerification,
        );
    }

    #[Test]
    public function anAssertionWithoutUserVerificationIsRefusedForSudoModeOnly(): void
    {
        $subject = $this->subject(['userVerification' => 'discouraged']);

        $login = $subject->createAssertionOptions('editor', self::USER_UID);
        self::assertFalse(
            $subject->verifyAssertionResponse(
                $this->assertion($login, flags: self::USER_PRESENT),
                $login->challengeToken,
                self::USER_UID,
            )->userVerified,
        );

        $sudo = $subject->createAssertionOptions('editor', self::USER_UID, AssertionPurpose::SudoMode);
        $this->expectException(RuntimeException::class);
        $this->expectExceptionCode(1700000035);
        $subject->verifyAssertionResponse(
            $this->assertion($sudo, flags: self::USER_PRESENT),
            $sudo->challengeToken,
            self::USER_UID,
            AssertionPurpose::SudoMode,
        );
    }

    /**
     * A passkey answered without user verification is the same single factor
     * as a passkey login without it, so the MFA challenge refuses it.
     */
    #[Test]
    public function theMfaChallengeRefusesAnAssertionWithoutUserVerification(): void
    {
        $subject = $this->subject(['userVerification' => 'discouraged']);
        $mfa     = $subject->createAssertionOptions('editor', self::USER_UID, AssertionPurpose::Mfa);

        $this->expectException(RuntimeException::class);
        $this->expectExceptionCode(1700000035);
        $subject->verifyAssertionResponse(
            $this->assertion($mfa, flags: self::USER_PRESENT),
            $mfa->challengeToken,
            self::USER_UID,
            AssertionPurpose::Mfa,
        );
    }

    /**
     * @return iterable<string, array{AssertionPurpose, AssertionPurpose}>
     */
    public static function swappedPurposes(): iterable
    {
        yield 'login challenge for sudo mode' => [AssertionPurpose::Login, AssertionPurpose::SudoMode];

        yield 'sudo mode challenge for login' => [AssertionPurpose::SudoMode, AssertionPurpose::Login];

        yield 'login challenge for the MFA challenge' => [AssertionPurpose::Login, AssertionPurpose::Mfa];

        yield 'MFA challenge for login' => [AssertionPurpose::Mfa, AssertionPurpose::Login];

        yield 'sudo mode challenge for the MFA challenge' => [AssertionPurpose::SudoMode, AssertionPurpose::Mfa];
    }

    #[Test]
    #[DataProvider('swappedPurposes')]
    public function aChallengeIsValidForItsOwnPurposeOnly(
        AssertionPurpose $issued,
        AssertionPurpose $presented,
    ): void {
        $subject   = $this->subject();
        $options   = $subject->createAssertionOptions('editor', self::USER_UID, $issued);
        $assertion = $this->assertion($options);

        $this->expectException(RuntimeException::class);
        $this->expectExceptionCode(1700000003);
        $subject->verifyAssertionResponse($assertion, $options->challengeToken, self::USER_UID, $presented);
    }

    /**
     * @return iterable<string, array{AssertionPurpose, string}>
     */
    public static function logMessages(): iterable
    {
        yield 'login' => [AssertionPurpose::Login, 'Passkey login successful'];

        yield 'sudo mode' => [AssertionPurpose::SudoMode, 'Passkey assertion for sudo mode verified'];

        yield 'MFA' => [AssertionPurpose::Mfa, 'Passkey assertion for MFA verified'];
    }

    #[Test]
    #[DataProvider('logMessages')]
    public function theLogNamesWhatTheAssertionWasFor(AssertionPurpose $purpose, string $message): void
    {
        $subject = $this->subject();
        $options = $subject->createAssertionOptions('editor', self::USER_UID, $purpose);

        $result = $subject->verifyAssertionResponse(
            $this->assertion($options),
            $options->challengeToken,
            self::USER_UID,
            $purpose,
        );

        self::assertTrue($result->userVerified);
        self::assertSame([$message], $this->infoMessages);
    }

    /**
     * @return iterable<string, array{AssertionPurpose, ?bool}>
     */
    public static function purposesAndStoredFlags(): iterable
    {
        foreach ([AssertionPurpose::Login, AssertionPurpose::SudoMode, AssertionPurpose::Mfa] as $purpose) {
            yield $purpose->value . ', flag unknown' => [$purpose, null];

            yield $purpose->value . ', flag 0' => [$purpose, false];
        }
    }

    #[Test]
    #[DataProvider('purposesAndStoredFlags')]
    public function anAssertionWithUserVerificationStoresTheFlagOnThePasskey(
        AssertionPurpose $purpose,
        ?bool $stored,
    ): void {
        $repository = $this->repositoryStoring($stored);
        $repository
            ->expects(self::once())
            ->method('markUserVerified')
            ->with(10);
        $subject = $this->subject([], $repository);
        $options = $subject->createAssertionOptions('editor', self::USER_UID, $purpose);

        $subject->verifyAssertionResponse(
            $this->assertion($options),
            $options->challengeToken,
            self::USER_UID,
            $purpose,
        );
    }

    #[Test]
    public function anAssertionWithUserVerificationWritesNothingWhenTheFlagIsAlreadySet(): void
    {
        $repository = $this->repositoryStoring(true);
        $repository
            ->expects(self::never())
            ->method('markUserVerified');
        $subject = $this->subject([], $repository);
        $options = $subject->createAssertionOptions('editor', self::USER_UID);

        $subject->verifyAssertionResponse($this->assertion($options), $options->challengeToken, self::USER_UID);
    }

    #[Test]
    #[TestWith([null])]
    #[TestWith([false])]
    #[TestWith([true])]
    public function anAssertionWithoutUserVerificationChangesNoStoredFlag(?bool $stored): void
    {
        $repository = $this->repositoryStoring($stored);
        $repository
            ->expects(self::never())
            ->method('markUserVerified');
        $subject = $this->subject(['userVerification' => 'discouraged'], $repository);
        $options = $subject->createAssertionOptions('editor', self::USER_UID);

        $result = $subject->verifyAssertionResponse(
            $this->assertion($options, flags: self::USER_PRESENT),
            $options->challengeToken,
            self::USER_UID,
        );

        self::assertFalse($result->userVerified);
    }

    #[Test]
    public function sudoModeAcceptsAConfiguredRelatedOrigin(): void
    {
        $subject = $this->subject(['relatedOrigins' => 'https://example.org']);
        $options = $subject->createAssertionOptions('editor', self::USER_UID, AssertionPurpose::SudoMode);

        self::assertTrue(
            $subject->verifyAssertionResponse(
                $this->assertion($options, origin: 'https://example.org'),
                $options->challengeToken,
                self::USER_UID,
                AssertionPurpose::SudoMode,
            )->userVerified,
        );
    }

    #[Test]
    public function sudoModeRefusesAnOriginThatIsNotConfigured(): void
    {
        $subject = $this->subject(['relatedOrigins' => 'https://example.org']);
        $options = $subject->createAssertionOptions('editor', self::USER_UID, AssertionPurpose::SudoMode);

        $this->expectException(RuntimeException::class);
        $this->expectExceptionCode(1700000035);
        $subject->verifyAssertionResponse(
            $this->assertion($options, origin: 'https://example.net'),
            $options->challengeToken,
            self::USER_UID,
            AssertionPurpose::SudoMode,
        );
    }

    /**
     * @param array<string, string> $settings
     */
    private function subject(array $settings = [], ?CredentialRepository $repository = null): WebAuthnService
    {
        $typo3ExtConfig = $this->createStub(ExtensionConfiguration::class);
        $typo3ExtConfig
            ->method('get')
            ->willReturn(
                [
                    'rpId'                => 'example.com',
                    'origin'              => 'https://example.com',
                    'allowedAlgorithms'   => 'ES256',
                    'challengeTtlSeconds' => 120,
                    ...$settings,
                ],
            );
        $configService = new ExtensionConfigurationService($typo3ExtConfig);

        $nonceCache = $this->createStub(FrontendInterface::class);
        $nonceCache
            ->method('get')
            ->willReturn('valid');
        $locker = $this->createStub(LockingStrategyInterface::class);
        $locker
            ->method('acquire')
            ->willReturn(true);
        $lockFactory = $this->createStub(LockFactory::class);
        $lockFactory
            ->method('createLocker')
            ->willReturn($locker);

        $credential = $this->credential();

        // A repository passed in is configured by its caller. The check is on null:
        // PHPUnit before version 12 returns a MockObject from createStub() too.
        if (!$repository instanceof CredentialRepository) {
            $repository = $this->createStub(CredentialRepository::class);
            $repository
                ->method('findByBeUser')
                ->willReturn([$credential]);
            $repository
                ->method('findByCredentialId')
                ->willReturn($credential);
        }

        $logger = new class ($this->infoMessages) extends AbstractLogger {
            /**
             * @param list<string> $infoMessages
             */
            public function __construct(private array &$infoMessages) {}

            public function log($level, string|Stringable $message, array $context = []): void
            {
                if ($level === 'info') {
                    $this->infoMessages[] = (string) $message;
                }
            }
        };

        return new WebAuthnService(
            $this->createStub(AttestationService::class),
            new AssertionService(
                $configService,
                new ChallengeService($nonceCache, $configService, $lockFactory, new NullLogger()),
                $repository,
                $logger,
                new WebAuthnCeremonyFactory($configService, new NullLogger()),
            ),
        );
    }

    private function credential(?bool $userVerified = null): Credential
    {
        return new Credential(
            uid: 10,
            beUser: self::USER_UID,
            credentialId: self::CREDENTIAL_ID,
            publicKeyCose: $this->cosePublicKey(),
            userHandle: 'handle-of-the-editor',
            transports: '[]',
            userVerification: UserVerificationState::fromValue($userVerified),
        );
    }

    private function repositoryStoring(?bool $userVerified): CredentialRepository&MockObject
    {
        $credential = $this->credential($userVerified);
        $repository = $this->createMock(CredentialRepository::class);
        $repository
            ->method('findByBeUser')
            ->willReturn([$credential]);
        $repository
            ->method('findByCredentialId')
            ->willReturn($credential);

        return $repository;
    }

    private function assertion(
        AssertionOptions $options,
        int $flags = self::USER_PRESENT_AND_VERIFIED,
        string $origin = 'https://example.com',
    ): string {
        $clientData = json_encode(
            [
                'type'        => 'webauthn.get',
                'challenge'   => $this->base64Url($options->options->challenge),
                'origin'      => $origin,
                'crossOrigin' => false,
            ],
            JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES,
        );
        $authenticatorData = hash('sha256', 'example.com', true) . chr($flags) . pack('N', 1);
        self::assertTrue(
            openssl_sign(
                $authenticatorData . hash('sha256', $clientData, true),
                $signature,
                $this->key,
                OPENSSL_ALGO_SHA256,
            ),
        );
        self::assertIsString($signature);

        return json_encode(
            [
                'type'     => 'public-key',
                'id'       => $this->base64Url(self::CREDENTIAL_ID),
                'rawId'    => $this->base64Url(self::CREDENTIAL_ID),
                'response' => [
                    'clientDataJSON'    => $this->base64Url($clientData),
                    'authenticatorData' => $this->base64Url($authenticatorData),
                    'signature'         => $this->base64Url($signature),
                ],
            ],
            JSON_THROW_ON_ERROR,
        );
    }

    private function cosePublicKey(): string
    {
        $details = openssl_pkey_get_details($this->key);
        self::assertIsArray($details);
        self::assertIsArray($details['ec']);
        self::assertIsString($details['ec']['x']);
        self::assertIsString($details['ec']['y']);

        return (string) MapObject::create()
            ->add(UnsignedIntegerObject::create(1), UnsignedIntegerObject::create(2))
            ->add(
                UnsignedIntegerObject::create(3),
                NegativeIntegerObject::create(-7),
            )
            ->add(NegativeIntegerObject::create(-1), UnsignedIntegerObject::create(1))
            ->add(
                NegativeIntegerObject::create(-2),
                ByteStringObject::create(str_pad($details['ec']['x'], 32, "\x00", STR_PAD_LEFT)),
            )
            ->add(
                NegativeIntegerObject::create(-3),
                ByteStringObject::create(str_pad($details['ec']['y'], 32, "\x00", STR_PAD_LEFT)),
            );
    }

    private function base64Url(string $data): string
    {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
    }
}
