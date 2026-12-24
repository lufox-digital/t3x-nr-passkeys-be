<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Tests\Unit\Service;

use Netresearch\NrPasskeysBe\Service\ExtensionConfigurationService;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use TYPO3\CMS\Core\Configuration\ExtensionConfiguration;
use TYPO3\CMS\Core\Utility\GeneralUtility;

use function hash;
use function str_repeat;

#[CoversClass(ExtensionConfigurationService::class)]
final class ExtensionConfigurationServiceTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        // A strict (non-empty, non-".*") trustedHostsPattern so the host-derivation
        // tests reach the Host fallback without tripping the fail-closed guard.
        $GLOBALS['TYPO3_CONF_VARS']['SYS']['trustedHostsPattern'] = '(^|\.)example\.(org|com)$';
        GeneralUtility::flushInternalRuntimeCaches();
    }

    protected function tearDown(): void
    {
        GeneralUtility::flushInternalRuntimeCaches();
        unset($_SERVER['HTTP_HOST'], $_SERVER['HTTPS'], $GLOBALS['TYPO3_CONF_VARS']['SYS']['trustedHostsPattern']);
        parent::tearDown();
    }

    /**
     * Create a real ExtensionConfigurationService with mocked TYPO3 ExtensionConfiguration.
     *
     * @param array<string, mixed>|null $settings null simulates non-array return
     */
    private function createService(?array $settings = []): ExtensionConfigurationService
    {
        $typo3ExtConfig = $this->createMock(ExtensionConfiguration::class);
        $typo3ExtConfig
            ->method('get')
            ->with('nr_passkeys_be')
            ->willReturn($settings);

        return new ExtensionConfigurationService($typo3ExtConfig);
    }

    // --- getConfiguration() tests ---
    #[Test]
    public function nonPositiveRateLimitSettingsUseTheDocumentedDefaults(): void
    {
        $config = $this
            ->createService(
                ['rateLimitMaxAttempts' => -1, 'rateLimitWindowSeconds' => '0', 'lockoutDurationSeconds' => 0],
            )
            ->getConfiguration();
        self::assertSame(10, $config->getRateLimitMaxAttempts());
        self::assertSame(300, $config->getRateLimitWindowSeconds());
        self::assertSame(900, $config->getLockoutDurationSeconds());
    }

    #[Test]
    public function getConfigurationReturnsDefaultValuesWithEmptySettings(): void
    {
        $service = $this->createService([]);
        $config  = $service->getConfiguration();
        self::assertSame('', $config->getRpId());
        self::assertSame('TYPO3 Backend', $config->getRpName());
        self::assertSame('', $config->getOrigin());
        self::assertSame(120, $config->getChallengeTtlSeconds());
        self::assertSame('required', $config->getUserVerification());
        self::assertTrue($config->isDiscoverableLoginEnabled());
        self::assertFalse($config->isDisablePasswordLogin());

        // Defensive fallback: when the settings key is absent, the service
        // returns false so an unconfigured install never silently bypasses
        // TYPO3 MFA. The "on-by-default" behaviour for fresh installs comes
        // from ext_conf_template.txt, which TYPO3 merges into the stored
        // config on activation/upgrade.
        self::assertFalse($config->isSkipMfaOnPasskeyAuth());
        self::assertSame(10, $config->getRateLimitMaxAttempts());
        self::assertSame(300, $config->getRateLimitWindowSeconds());
        self::assertSame(5, $config->getLockoutThreshold());
        self::assertSame(900, $config->getLockoutDurationSeconds());
        self::assertSame('ES256', $config->getAllowedAlgorithms());
    }

    #[Test]
    public function getConfigurationUsesProvidedSettings(): void
    {
        $service = $this->createService(
            [
                'rpId'                     => 'example.com',
                'rpName'                   => 'My TYPO3 Site',
                'origin'                   => 'https://example.com',
                'challengeTtlSeconds'      => 60,
                'userVerification'         => 'preferred',
                'discoverableLoginEnabled' => true,
                'disablePasswordLogin'     => true,
                'skipMfaOnPasskeyAuth'     => false,
                'rateLimitMaxAttempts'     => 20,
                'rateLimitWindowSeconds'   => 600,
                'lockoutThreshold'         => 10,
                'lockoutDurationSeconds'   => 1800,
                'allowedAlgorithms'        => 'ES256,RS256',
            ],
        );
        $config = $service->getConfiguration();
        self::assertSame('example.com', $config->getRpId());
        self::assertSame('My TYPO3 Site', $config->getRpName());
        self::assertSame('https://example.com', $config->getOrigin());
        self::assertSame(60, $config->getChallengeTtlSeconds());
        self::assertSame('preferred', $config->getUserVerification());
        self::assertTrue($config->isDiscoverableLoginEnabled());
        self::assertTrue($config->isDisablePasswordLogin());
        self::assertFalse($config->isSkipMfaOnPasskeyAuth());
        self::assertSame(20, $config->getRateLimitMaxAttempts());
        self::assertSame(600, $config->getRateLimitWindowSeconds());
        self::assertSame(10, $config->getLockoutThreshold());
        self::assertSame(1800, $config->getLockoutDurationSeconds());
        self::assertSame('ES256,RS256', $config->getAllowedAlgorithms());
    }

    #[Test]
    public function getConfigurationHandlesNonArrayReturnFromExtensionConfig(): void
    {
        $this->expectException(RuntimeException::class);
        $this->createService(null);
    }

    // --- getAllowedOrigins() tests ---
    #[Test]
    public function getAllowedOriginsContainsOnlyTheOriginWithoutRelatedOrigins(): void
    {
        $service = $this->createService(['origin' => 'https://example.com']);
        self::assertSame(['https://example.com'], $service->getAllowedOrigins());
    }

    #[Test]
    public function getAllowedOriginsAddsValidRelatedOriginsOnce(): void
    {
        $service = $this->createService(
            [
                'origin'         => 'https://example.com',
                'relatedOrigins' => 'https://example.org, https://example.com,https://example.org/,example.net',
            ],
        );
        self::assertSame(['https://example.com', 'https://example.org'], $service->getAllowedOrigins());
    }

    #[Test]
    public function getAllowedOriginsUsesTheAutoDetectedOrigin(): void
    {
        $_SERVER['HTTP_HOST'] = 'cms.example.com';
        $_SERVER['HTTPS']     = 'on';
        $service              = $this->createService(['relatedOrigins' => 'https://example.org']);
        self::assertSame(['https://cms.example.com', 'https://example.org'], $service->getAllowedOrigins());
    }

    // --- getEffectiveRpId() tests ---
    #[Test]
    public function getEffectiveRpIdReturnsConfiguredRpIdWhenSet(): void
    {
        $service = $this->createService(['rpId' => 'mysite.example.com']);
        self::assertSame('mysite.example.com', $service->getEffectiveRpId());
    }

    #[Test]
    public function getEffectiveRpIdFallsBackToHttpHostWhenRpIdEmpty(): void
    {
        $_SERVER['HTTP_HOST'] = 'server.example.org';
        GeneralUtility::flushInternalRuntimeCaches();
        $service = $this->createService(['rpId' => '']);
        self::assertSame('server.example.org', $service->getEffectiveRpId());
    }

    #[Test]
    public function getEffectiveRpIdFallsBackToLocalhostWhenNoHttpHost(): void
    {
        unset($_SERVER['HTTP_HOST']);
        GeneralUtility::flushInternalRuntimeCaches();
        $service = $this->createService(['rpId' => '']);
        self::assertSame('localhost', $service->getEffectiveRpId());
    }

    /**
     * Browsers refuse a relying party ID with a port, while the origin needs it.
     */
    #[Test]
    #[DataProvider('hostHeaders')]
    public function autoDetectionPutsThePortOnlyIntoTheOrigin(string $httpHost, string $rpId, string $origin): void
    {
        $_SERVER['HTTP_HOST'] = $httpHost;
        $_SERVER['HTTPS']     = 'on';
        $service              = $this->createService([]);
        self::assertSame($rpId, $service->getEffectiveRpId());
        self::assertSame($origin, $service->getEffectiveOrigin());
    }

    /**
     * @return iterable<string, array{string, string, string}>
     */
    public static function hostHeaders(): iterable
    {
        // The ID of an installation on the default port must stay, or its passkeys are lost.
        yield 'host without port' => ['cms.example.com', 'cms.example.com', 'https://cms.example.com'];

        yield 'host with port' => ['cms.example.com:8443', 'cms.example.com', 'https://cms.example.com:8443'];

        yield 'localhost with port' => ['localhost:18437', 'localhost', 'https://localhost:18437'];

        yield 'IPv6 host without port' => ['[::1]', '[::1]', 'https://[::1]'];

        yield 'IPv6 host with port' => ['[::1]:8443', '[::1]', 'https://[::1]:8443'];
    }

    // --- getEffectiveOrigin() tests ---
    #[Test]
    public function getEffectiveOriginReturnsConfiguredOriginWhenSet(): void
    {
        $service = $this->createService(['origin' => 'https://mysite.example.com']);
        self::assertSame('https://mysite.example.com', $service->getEffectiveOrigin());
    }

    #[Test]
    public function getEffectiveOriginBuildsHttpsOriginFromServerVars(): void
    {
        $_SERVER['HTTPS']     = 'on';
        $_SERVER['HTTP_HOST'] = 'secure.example.com';
        GeneralUtility::flushInternalRuntimeCaches();
        $service = $this->createService(['origin' => '']);
        self::assertSame('https://secure.example.com', $service->getEffectiveOrigin());
    }

    #[Test]
    public function getEffectiveOriginBuildsHttpOriginWhenHttpsOff(): void
    {
        $_SERVER['HTTPS']     = '';
        $_SERVER['HTTP_HOST'] = 'plain.example.com';
        GeneralUtility::flushInternalRuntimeCaches();
        $service = $this->createService(['origin' => '']);
        self::assertSame('http://plain.example.com', $service->getEffectiveOrigin());
    }

    #[Test]
    public function getEffectiveOriginBuildsHttpOriginWhenHttpsNotSet(): void
    {
        unset($_SERVER['HTTPS']);
        $_SERVER['HTTP_HOST'] = 'plain.example.com';
        GeneralUtility::flushInternalRuntimeCaches();
        $service = $this->createService(['origin' => '']);
        self::assertSame('http://plain.example.com', $service->getEffectiveOrigin());
    }

    #[Test]
    public function getEffectiveOriginFallsBackToLocalhostWhenNoServerVars(): void
    {
        unset($_SERVER['HTTPS'], $_SERVER['HTTP_HOST']);
        GeneralUtility::flushInternalRuntimeCaches();
        $service = $this->createService(['origin' => '']);
        self::assertSame('http://localhost', $service->getEffectiveOrigin());
    }

    #[Test]
    public function getEffectiveOriginIgnoresConfiguredRpIdForOrigin(): void
    {
        // Even when rpId is set, origin should not use it -- origin is a separate setting
        $_SERVER['HTTPS']     = 'on';
        $_SERVER['HTTP_HOST'] = 'host.example.com';
        GeneralUtility::flushInternalRuntimeCaches();
        $service = $this->createService(['rpId' => 'rpid.example.com', 'origin' => '']);

        // Origin should come from HTTP_HOST, not rpId
        self::assertSame('https://host.example.com', $service->getEffectiveOrigin());
    }

    #[Test]
    public function getEffectiveRpIdThrowsWhenHostTrustDisabledByAllowAllPattern(): void
    {
        // trustedHostsPattern '.*' makes VerifyHostHeader accept any Host header,
        // so the request-derived rpId would be attacker-controllable.
        $_SERVER['HTTP_HOST']                                     = 'attacker.evil.example';
        $GLOBALS['TYPO3_CONF_VARS']['SYS']['trustedHostsPattern'] = '.*';
        GeneralUtility::flushInternalRuntimeCaches();
        $service = $this->createService(['rpId' => '']);
        $this->expectException(RuntimeException::class);
        $this->expectExceptionCode(1700000060);
        $service->getEffectiveRpId();
    }

    #[Test]
    public function getEffectiveOriginThrowsWhenHostTrustDisabledByEmptyPattern(): void
    {
        // Empty trustedHostsPattern is also treated as allow-all by VerifyHostHeader.
        $_SERVER['HTTP_HOST']                                     = 'attacker.evil.example';
        $GLOBALS['TYPO3_CONF_VARS']['SYS']['trustedHostsPattern'] = '';
        GeneralUtility::flushInternalRuntimeCaches();
        $service = $this->createService(['origin' => '']);
        $this->expectException(RuntimeException::class);
        $this->expectExceptionCode(1700000060);
        $service->getEffectiveOrigin();
    }

    #[Test]
    public function getEffectiveRpIdThrowsWhenHostTrustDisabledByEmptyPattern(): void
    {
        $_SERVER['HTTP_HOST']                                     = 'attacker.evil.example';
        $GLOBALS['TYPO3_CONF_VARS']['SYS']['trustedHostsPattern'] = '';
        GeneralUtility::flushInternalRuntimeCaches();
        $service = $this->createService(['rpId' => '']);
        $this->expectException(RuntimeException::class);
        $this->expectExceptionCode(1700000060);
        $service->getEffectiveRpId();
    }

    #[Test]
    public function getEffectiveOriginThrowsWhenHostTrustDisabledByAllowAllPattern(): void
    {
        $_SERVER['HTTP_HOST']                                     = 'attacker.evil.example';
        $GLOBALS['TYPO3_CONF_VARS']['SYS']['trustedHostsPattern'] = '.*';
        GeneralUtility::flushInternalRuntimeCaches();
        $service = $this->createService(['origin' => '']);
        $this->expectException(RuntimeException::class);
        $this->expectExceptionCode(1700000060);
        $service->getEffectiveOrigin();
    }

    #[Test]
    public function getEffectiveRpIdReturnsLocalhostWithoutThrowingWhenHostEmptyEvenIfTrustDisabled(): void
    {
        // CLI / cron / background: no Host header to spoof. Host-trust enforcement
        // must not fire, since the 'localhost' fallback is a safe anchor.
        unset($_SERVER['HTTP_HOST']);
        $GLOBALS['TYPO3_CONF_VARS']['SYS']['trustedHostsPattern'] = '';
        GeneralUtility::flushInternalRuntimeCaches();
        $service = $this->createService(['rpId' => '']);
        self::assertSame('localhost', $service->getEffectiveRpId());
    }

    #[Test]
    public function getEffectiveOriginReturnsLocalhostWithoutThrowingWhenHostEmptyEvenIfTrustDisabled(): void
    {
        unset($_SERVER['HTTP_HOST'], $_SERVER['HTTPS']);
        $GLOBALS['TYPO3_CONF_VARS']['SYS']['trustedHostsPattern'] = '.*';
        GeneralUtility::flushInternalRuntimeCaches();
        $service = $this->createService(['origin' => '']);
        self::assertSame('http://localhost', $service->getEffectiveOrigin());
    }

    #[Test]
    public function getConfigurationReturnsSameInstanceOnMultipleCalls(): void
    {
        $service = $this->createService(['rpId' => 'test.example.com']);
        $config1 = $service->getConfiguration();
        $config2 = $service->getConfiguration();
        self::assertSame($config1, $config2);
    }

    // --- getEncryptionKey() tests ---
    #[Test]
    public function getEncryptionKeyReturnsValidKey(): void
    {
        $key                                                = str_repeat('a', 32);
        $GLOBALS['TYPO3_CONF_VARS']['SYS']['encryptionKey'] = $key;
        $service                                            = $this->createService();
        $result                                             = $service->getEncryptionKey();
        self::assertSame($key, $result);
        unset($GLOBALS['TYPO3_CONF_VARS']);
    }

    #[Test]
    public function getEncryptionKeyReturnsLongerKeyUnchanged(): void
    {
        $key                                                = str_repeat('x', 64);
        $GLOBALS['TYPO3_CONF_VARS']['SYS']['encryptionKey'] = $key;
        $service                                            = $this->createService();
        $result                                             = $service->getEncryptionKey();
        self::assertSame($key, $result);
        unset($GLOBALS['TYPO3_CONF_VARS']);
    }

    #[Test]
    public function getEncryptionKeyThrowsWhenKeyIsMissing(): void
    {
        unset($GLOBALS['TYPO3_CONF_VARS']);
        $service = $this->createService();

        try {
            $service->getEncryptionKey();
            self::fail('Expected RuntimeException was not thrown');
        } catch (RuntimeException $e) {
            self::assertSame(1700000050, $e->getCode());
            self::assertStringContainsString('encryptionKey is missing or too short', $e->getMessage());
        }
    }

    #[Test]
    public function getEncryptionKeyThrowsWhenKeyIsEmpty(): void
    {
        $GLOBALS['TYPO3_CONF_VARS']['SYS']['encryptionKey'] = '';
        $service                                            = $this->createService();
        $this->expectException(RuntimeException::class);
        $this->expectExceptionCode(1700000050);

        try {
            $service->getEncryptionKey();
        } finally {
            unset($GLOBALS['TYPO3_CONF_VARS']);
        }
    }

    #[Test]
    public function getEncryptionKeyThrowsWhenKeyIsTooShort(): void
    {
        $GLOBALS['TYPO3_CONF_VARS']['SYS']['encryptionKey'] = 'short-key-under-32';
        $service                                            = $this->createService();
        $this->expectException(RuntimeException::class);
        $this->expectExceptionCode(1700000050);

        try {
            $service->getEncryptionKey();
        } finally {
            unset($GLOBALS['TYPO3_CONF_VARS']);
        }
    }

    #[Test]
    public function hashUsernameReturnsTheKeyedDigestOfTheUsername(): void
    {
        // Known-answer vector: HMAC-SHA256 over the username, keyed with an HKDF-derived
        // key that is bound to this purpose (info "nr_passkeys_be_username_hash").
        $GLOBALS['TYPO3_CONF_VARS']['SYS']['encryptionKey'] = str_repeat('k', 32);

        try {
            self::assertSame(
                '541c01cdc9d6ef917027f2da69dbc62f5ab163ccde5a0cad14fe940f8fdb16ac',
                $this
                    ->createService()
                    ->hashUsername('kim.wolters'),
            );
        } finally {
            unset($GLOBALS['TYPO3_CONF_VARS']);
        }
    }

    #[Test]
    public function hashUsernameDiffersFromThePlainDigestAndFollowsTheEncryptionKey(): void
    {
        $service = $this->createService();

        try {
            $GLOBALS['TYPO3_CONF_VARS']['SYS']['encryptionKey'] = str_repeat('k', 32);
            $first                                              = $service->hashUsername('kim.wolters');
            $GLOBALS['TYPO3_CONF_VARS']['SYS']['encryptionKey'] = str_repeat('j', 32);
            $second                                             = $service->hashUsername('kim.wolters');
        } finally {
            unset($GLOBALS['TYPO3_CONF_VARS']);
        }

        self::assertNotSame(hash('sha256', 'kim.wolters'), $first);
        self::assertNotSame($first, $second);
        self::assertSame('ff6a46c1bbe96f265c992a4f526848632f9e6c9284af5279868abf2a5612c317', $second);
    }

    #[Test]
    #[DataProvider('unusableEncryptionKeys')]
    public function hashUsernameRefusesToHashWithoutAUsableEncryptionKey(?string $key): void
    {
        if ($key === null) {
            unset($GLOBALS['TYPO3_CONF_VARS']);
        } else {
            $GLOBALS['TYPO3_CONF_VARS']['SYS']['encryptionKey'] = $key;
        }

        $service = $this->createService();
        $this->expectException(RuntimeException::class);
        $this->expectExceptionCode(1700000050);

        try {
            $service->hashUsername('kim.wolters');
        } finally {
            unset($GLOBALS['TYPO3_CONF_VARS']);
        }
    }

    /**
     * @return array<string, array{0: string|null}>
     */
    public static function unusableEncryptionKeys(): array
    {
        return ['missing' => [null], 'empty' => [''], 'too short' => ['short-key-under-32']];
    }

    #[Test]
    public function hashClientIdentifierReturnsTheKeyedDigestWithItsOwnKey(): void
    {
        $GLOBALS['TYPO3_CONF_VARS']['SYS']['encryptionKey'] = str_repeat('k', 32);

        try {
            $service = $this->createService();
            $digest  = $service->hashClientIdentifier('10.0.0.1');
        } finally {
            unset($GLOBALS['TYPO3_CONF_VARS']);
        }

        self::assertSame('32c78f6793455b9481ab69fea066f531816796832440d96dd2273ba7472fdc04', $digest);

        // The username digest of the same input uses another derived key.
        self::assertNotSame('c4800813f1bb327d41db5d917f0fb392e0666a59db1e83c39d77dd0f8ba1ab38', $digest);
        self::assertNotSame(hash('sha256', '10.0.0.1'), $digest);
    }

    #[Test]
    public function hashClientIdentifierRefusesToHashWithoutAUsableEncryptionKey(): void
    {
        $GLOBALS['TYPO3_CONF_VARS']['SYS']['encryptionKey'] = '';
        $service                                            = $this->createService();
        $this->expectException(RuntimeException::class);
        $this->expectExceptionCode(1700000050);

        try {
            $service->hashClientIdentifier('10.0.0.1');
        } finally {
            unset($GLOBALS['TYPO3_CONF_VARS']);
        }
    }

    #[Test]
    public function getEncryptionKeyThrowsWhenKeyIsExactly31Chars(): void
    {
        // 31 chars -- one short of the minimum
        $GLOBALS['TYPO3_CONF_VARS']['SYS']['encryptionKey'] = str_repeat('z', 31);
        $service                                            = $this->createService();
        $this->expectException(RuntimeException::class);
        $this->expectExceptionCode(1700000050);

        try {
            $service->getEncryptionKey();
        } finally {
            unset($GLOBALS['TYPO3_CONF_VARS']);
        }
    }

    #[Test]
    public function getEncryptionKeyPassesWhenKeyIsExactly32Chars(): void
    {
        $key                                                = str_repeat('k', 32);
        $GLOBALS['TYPO3_CONF_VARS']['SYS']['encryptionKey'] = $key;
        $service                                            = $this->createService();
        $result                                             = $service->getEncryptionKey();
        self::assertSame($key, $result);
        unset($GLOBALS['TYPO3_CONF_VARS']);
    }

    #[Test]
    public function getEncryptionKeyThrowsWhenTypo3ConfVarsIsNotArray(): void
    {
        $GLOBALS['TYPO3_CONF_VARS'] = 'not-an-array';
        $service                    = $this->createService();
        $this->expectException(RuntimeException::class);
        $this->expectExceptionCode(1700000050);

        try {
            $service->getEncryptionKey();
        } finally {
            unset($GLOBALS['TYPO3_CONF_VARS']);
        }
    }

    #[Test]
    public function getEncryptionKeyThrowsWhenSysKeyIsMissing(): void
    {
        $GLOBALS['TYPO3_CONF_VARS'] = ['SYS' => []];
        $service                    = $this->createService();
        $this->expectException(RuntimeException::class);
        $this->expectExceptionCode(1700000050);

        try {
            $service->getEncryptionKey();
        } finally {
            unset($GLOBALS['TYPO3_CONF_VARS']);
        }
    }

    #[Test]
    public function getEncryptionKeyThrowsWhenEncryptionKeyIsNotString(): void
    {
        $GLOBALS['TYPO3_CONF_VARS']['SYS']['encryptionKey'] = 12345;
        $service                                            = $this->createService();
        $this->expectException(RuntimeException::class);
        $this->expectExceptionCode(1700000050);

        try {
            $service->getEncryptionKey();
        } finally {
            unset($GLOBALS['TYPO3_CONF_VARS']);
        }
    }
}
