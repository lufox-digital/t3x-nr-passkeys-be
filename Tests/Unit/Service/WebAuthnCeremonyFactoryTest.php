<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Tests\Unit\Service;

use Netresearch\NrPasskeysBe\Service\ExtensionConfigurationService;
use Netresearch\NrPasskeysBe\Service\WebAuthnCeremonyFactory;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;
use Symfony\Component\Uid\Uuid;
use Throwable;
use TYPO3\CMS\Core\Configuration\ExtensionConfiguration;
use Webauthn\AttestationStatement\AttestationObject;
use Webauthn\AttestationStatement\AttestationStatement;
use Webauthn\AuthenticatorAssertionResponse;
use Webauthn\AuthenticatorAttestationResponse;
use Webauthn\AuthenticatorData;
use Webauthn\CeremonyStep\CeremonyStepManager;
use Webauthn\CeremonyStep\CeremonyStepManagerFactory;
use Webauthn\CollectedClientData;
use Webauthn\CredentialRecord;
use Webauthn\PublicKeyCredentialCreationOptions;
use Webauthn\PublicKeyCredentialRequestOptions;
use Webauthn\PublicKeyCredentialRpEntity;
use Webauthn\PublicKeyCredentialUserEntity;
use Webauthn\TrustPath\EmptyTrustPath;

use function base64_encode;
use function json_encode;
use function rtrim;
use function str_repeat;
use function strtr;

/**
 * Runs the request (login) and creation (registration) ceremonies of the
 * factory against a client origin and checks whether the origin step lets
 * it pass. The responses are deliberately incomplete: a passing origin makes
 * a later step fail with a message that does not concern the origin.
 */
#[CoversClass(WebAuthnCeremonyFactory::class)]
final class WebAuthnCeremonyFactoryTest extends TestCase
{
    private const RP_ID = 'example.com';

    private const CHALLENGE = 'challenge-bytes-0123456789abcdef';

    private const USER_HANDLE = 'user-handle';

    private const RELATED_ORIGINS = 'https://example.org, https://cms.example.net:8443';

    /**
     * @return iterable<string, array{string, bool}>
     */
    public static function clientOrigins(): iterable
    {
        yield 'configured origin' => ['https://example.com', true];

        yield 'related origin' => ['https://example.org', true];

        yield 'related origin with port' => ['https://cms.example.net:8443', true];

        yield 'unlisted origin' => ['https://attacker.example', false];

        yield 'related host on another port' => ['https://example.org:8443', false];

        yield 'related host over http' => ['http://example.org', false];
    }

    #[Test]
    #[DataProvider('clientOrigins')]
    public function requestCeremonyAcceptsTheConfiguredAndRelatedOriginsOnly(
        string $clientOrigin,
        bool $accepted,
    ): void {
        $response = AuthenticatorAssertionResponse::create(
            $this->clientData('webauthn.get', $clientOrigin),
            $this->authenticatorData(),
            'signature',
            self::USER_HANDLE,
        );
        $options = PublicKeyCredentialRequestOptions::create(self::CHALLENGE, self::RP_ID);

        $this->assertOriginOutcome($this
            ->createFactory()
            ->requestCeremony(), $response, $options, $accepted);
    }

    #[Test]
    #[DataProvider('clientOrigins')]
    public function creationCeremonyAcceptsTheConfiguredAndRelatedOriginsOnly(
        string $clientOrigin,
        bool $accepted,
    ): void {
        $response = AuthenticatorAttestationResponse::create(
            $this->clientData('webauthn.create', $clientOrigin),
            AttestationObject::create(
                '',
                AttestationStatement::createNone('none', [], new EmptyTrustPath()),
                $this->authenticatorData(),
            ),
        );
        $options = PublicKeyCredentialCreationOptions::create(
            PublicKeyCredentialRpEntity::create('Test', self::RP_ID),
            PublicKeyCredentialUserEntity::create('user', self::USER_HANDLE, 'User'),
            self::CHALLENGE,
        );

        $this->assertOriginOutcome($this
            ->createFactory()
            ->creationCeremony(), $response, $options, $accepted);
    }

    #[Test]
    public function withoutRelatedOriginsARelatedOriginIsRejected(): void
    {
        $response = AuthenticatorAssertionResponse::create(
            $this->clientData('webauthn.get', 'https://example.org'),
            $this->authenticatorData(),
            'signature',
            self::USER_HANDLE,
        );
        $options = PublicKeyCredentialRequestOptions::create(self::CHALLENGE, self::RP_ID);

        $this->assertOriginOutcome($this
            ->createFactory('')
            ->requestCeremony(), $response, $options, false);
    }

    private function createFactory(string $relatedOrigins = self::RELATED_ORIGINS): CeremonyStepManagerFactory
    {
        $typo3ExtConfig = $this->createMock(ExtensionConfiguration::class);
        $typo3ExtConfig
            ->method('get')
            ->with('nr_passkeys_be')
            ->willReturn(
                [
                    'rpId'              => self::RP_ID,
                    'origin'            => 'https://example.com',
                    'relatedOrigins'    => $relatedOrigins,
                    'allowedAlgorithms' => 'ES256',
                ],
            );

        return (new WebAuthnCeremonyFactory(new ExtensionConfigurationService($typo3ExtConfig), new NullLogger()))->createCeremonyFactory();
    }

    private function clientData(string $type, string $origin): CollectedClientData
    {
        $json = (string) json_encode(['type' => $type, 'challenge' => $this->base64Url(self::CHALLENGE), 'origin' => $origin]);

        return CollectedClientData::create(
            $json,
            ['type' => $type, 'challenge' => $this->base64Url(self::CHALLENGE), 'origin' => $origin],
        );
    }

    private function authenticatorData(): AuthenticatorData
    {
        // Wrong rpIdHash on purpose: a response that passes the origin step
        // fails right after it, before any signature or attestation check.
        return AuthenticatorData::create('', str_repeat("\x00", 32), "\x05", 0);
    }

    private function assertOriginOutcome(
        CeremonyStepManager $ceremony,
        AuthenticatorAssertionResponse|AuthenticatorAttestationResponse $response,
        PublicKeyCredentialRequestOptions|PublicKeyCredentialCreationOptions $options,
        bool $accepted,
    ): void {
        $record = CredentialRecord::create(
            publicKeyCredentialId: 'credential-id',
            type: 'public-key',
            transports: [],
            attestationType: 'none',
            trustPath: new EmptyTrustPath(),
            aaguid: Uuid::v4(),
            credentialPublicKey: 'cose-public-key',
            userHandle: self::USER_HANDLE,
            counter: 0,
        );

        try {
            $ceremony->process($record, $response, $options, self::USER_HANDLE, self::RP_ID);
            self::fail('The incomplete response must not pass the ceremony');
        } catch (Throwable $e) {
            $message = $e->getMessage();
        }

        if ($accepted) {
            self::assertStringNotContainsStringIgnoringCase('origin', $message);
            self::assertStringNotContainsStringIgnoringCase('scheme', $message);
            self::assertStringNotContainsStringIgnoringCase('challenge', $message);
        } else {
            self::assertStringContainsString('Invalid origin', $message);
        }
    }

    private function base64Url(string $value): string
    {
        return rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
    }
}
