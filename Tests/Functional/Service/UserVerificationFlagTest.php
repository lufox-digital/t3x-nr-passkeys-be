<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Tests\Functional\Service;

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
use Netresearch\NrPasskeysBe\Service\CredentialRepository;
use Netresearch\NrPasskeysBe\Service\WebAuthnService;
use OpenSSLAsymmetricKey;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use Symfony\Component\Uid\Uuid;
use TYPO3\CMS\Core\Cache\Backend\TransientMemoryBackend;
use TYPO3\TestingFramework\Core\Functional\FunctionalTestCase;
use Webauthn\CredentialRecord;
use Webauthn\TrustPath\EmptyTrustPath;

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
 * Stores the user verification flag of a passkey: at registration from the
 * authenticator data of the registration, and at an assertion only when that
 * assertion carries the user verification bit. The assertions are signed by a
 * software authenticator and verified by the real services against the
 * database.
 */
#[CoversClass(AttestationService::class)]
#[CoversClass(AssertionService::class)]
#[CoversClass(CredentialRepository::class)]
final class UserVerificationFlagTest extends FunctionalTestCase
{
    private const CREDENTIAL_ID = 'credential-of-the-editor';

    private const USER_PRESENT = 0x1;

    private const USER_PRESENT_AND_VERIFIED = 0x5;

    protected array $coreExtensionsToLoad = ['setup'];

    protected array $testExtensionsToLoad = ['netresearch/nr-passkeys-be'];

    protected array $configurationToUseInTestInstance = [
        'SYS' => [
            'caching' => [
                'cacheConfigurations' => [
                    'nr_passkeys_be_nonce'     => ['backend' => TransientMemoryBackend::class],
                    'nr_passkeys_be_ratelimit' => ['backend' => TransientMemoryBackend::class],
                ],
            ],
        ],
        'EXTENSIONS' => [
            'nr_passkeys_be' => [
                'rpId'              => 'example.com',
                'origin'            => 'https://example.com',
                'allowedAlgorithms' => 'ES256',
                'userVerification'  => 'discouraged',
            ],
        ],
    ];

    private OpenSSLAsymmetricKey $key;

    private CredentialRepository $repository;

    private WebAuthnService $webAuthnService;

    protected function setUp(): void
    {
        parent::setUp();
        $this->importCSVDataSet(__DIR__ . '/../../Fixtures/be_users.csv');
        $key = openssl_pkey_new(['curve_name' => 'prime256v1', 'private_key_type' => OPENSSL_KEYTYPE_EC]);
        self::assertInstanceOf(OpenSSLAsymmetricKey::class, $key);
        $this->key             = $key;
        $this->repository      = $this->get(CredentialRepository::class);
        $this->webAuthnService = $this->get(WebAuthnService::class);
    }

    /**
     * @return iterable<string, array{?bool, ?bool}>
     */
    public static function registrations(): iterable
    {
        yield 'user verified' => [true, true];

        yield 'not user verified' => [false, false];

        yield 'not reported' => [null, null];
    }

    #[Test]
    #[DataProvider('registrations')]
    public function aRegistrationStoresTheUserVerificationOfItsAuthenticatorData(
        ?bool $uvInitialized,
        ?bool $stored,
    ): void {
        $source = CredentialRecord::create(
            'registered-id',
            'public-key',
            [],
            'none',
            new EmptyTrustPath(),
            Uuid::v4(),
            'cose-key',
            'handle',
            0,
            uvInitialized: $uvInitialized,
        );

        $this->webAuthnService->storeCredential($source, 1, 'Key');

        $row = $this->repository->findByCredentialId('registered-id');
        self::assertInstanceOf(Credential::class, $row);
        self::assertSame($stored, $row->getUserVerified());
    }

    /**
     * @return iterable<string, array{AssertionPurpose, ?bool}>
     */
    public static function purposesAndStoredFlags(): iterable
    {
        foreach ([AssertionPurpose::Login, AssertionPurpose::Mfa] as $purpose) {
            yield $purpose->value . ', flag unknown' => [$purpose, null];

            yield $purpose->value . ', flag 0' => [$purpose, false];
        }
    }

    #[Test]
    #[DataProvider('purposesAndStoredFlags')]
    public function anAssertionWithUserVerificationStoresOne(AssertionPurpose $purpose, ?bool $before): void
    {
        $this->storePasskey($before);

        $this->assert($purpose, self::USER_PRESENT_AND_VERIFIED);

        self::assertTrue($this->storedFlag());
    }

    #[Test]
    #[TestWith([null])]
    #[TestWith([false])]
    #[TestWith([true])]
    public function anAssertionWithoutUserVerificationChangesNothing(?bool $before): void
    {
        $this->storePasskey($before);

        $this->assert(AssertionPurpose::Login, self::USER_PRESENT);

        self::assertSame($before, $this->storedFlag());
    }

    private function storePasskey(?bool $userVerified): void
    {
        $this->repository->save(
            new Credential(
                beUser: 1,
                credentialId: self::CREDENTIAL_ID,
                publicKeyCose: $this->cosePublicKey(),
                userHandle: 'handle-of-the-editor',
                transports: '[]',
                label: 'Key',
                userVerification: UserVerificationState::fromValue($userVerified),
            ),
        );
    }

    private function storedFlag(): ?bool
    {
        $row = $this->repository->findByCredentialId(self::CREDENTIAL_ID);
        self::assertInstanceOf(Credential::class, $row);

        return $row->getUserVerified();
    }

    private function assert(AssertionPurpose $purpose, int $flags): void
    {
        $options = $this->webAuthnService->createAssertionOptions('editor', 1, $purpose);

        $this->webAuthnService->verifyAssertionResponse(
            $this->assertion($options, $flags),
            $options->challengeToken,
            1,
            $purpose,
        );
    }

    private function assertion(AssertionOptions $options, int $flags): string
    {
        $clientData = json_encode(
            [
                'type'        => 'webauthn.get',
                'challenge'   => $this->base64Url($options->options->challenge),
                'origin'      => 'https://example.com',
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
