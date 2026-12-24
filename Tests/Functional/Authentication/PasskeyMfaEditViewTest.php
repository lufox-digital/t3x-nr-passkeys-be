<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Tests\Functional\Authentication;

use Netresearch\NrPasskeysBe\Authentication\Mfa\PasskeyMfaProvider;
use Netresearch\NrPasskeysBe\Authentication\Mfa\PasskeyMfaRenderer;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use TYPO3\CMS\Core\Authentication\Mfa\MfaProviderPropertyManager;
use TYPO3\CMS\Core\Authentication\Mfa\MfaProviderRegistry;
use TYPO3\CMS\Core\Authentication\Mfa\MfaViewType;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\Http\ServerRequest;
use TYPO3\CMS\Core\Localization\LanguageServiceFactory;
use TYPO3\TestingFramework\Core\Functional\FunctionalTestCase;

use function enum_exists;

/**
 * The edit view of the MFA provider "Passkey", from the provider registry of
 * the core to the passkey management panel: the container has to connect the
 * two, because the provider knows the panel only as an interface.
 */
#[CoversClass(PasskeyMfaProvider::class)]
#[CoversClass(PasskeyMfaRenderer::class)]
final class PasskeyMfaEditViewTest extends FunctionalTestCase
{
    private const USER_UID = 5;

    protected array $coreExtensionsToLoad = ['setup'];

    protected array $testExtensionsToLoad = ['netresearch/nr-passkeys-be'];

    protected function setUp(): void
    {
        parent::setUp();
        $this->importCSVDataSet(__DIR__ . '/../../Fixtures/be_users.csv');
        $backendUser     = $this->setUpBackendUser(self::USER_UID);
        $GLOBALS['LANG'] = $this
            ->get(LanguageServiceFactory::class)
            ->createFromUserPreferences($backendUser);
    }

    protected function tearDown(): void
    {
        unset($GLOBALS['BE_USER'], $GLOBALS['LANG']);
        parent::tearDown();
    }

    #[Test]
    public function theCoreGetsThePanelWithThePasskeysOfTheUser(): void
    {
        foreach (['laptop' => self::USER_UID, 'phone' => self::USER_UID, 'foreign' => 1] as $name => $userUid) {
            $this
                ->get(ConnectionPool::class)
                ->getConnectionForTable('tx_nrpasskeysbe_credential')
                ->insert(
                    'tx_nrpasskeysbe_credential',
                    ['be_user' => $userUid, 'credential_id' => $name, 'public_key_cose' => 'x', 'label' => $name],
                );
        }

        $provider = $this
            ->get(MfaProviderRegistry::class)
            ->getProvider(PasskeyMfaProvider::IDENTIFIER);
        $html = (string) $provider
            ->handleRequest(
                new ServerRequest('https://example.com/typo3/mfa', 'GET'),
                MfaProviderPropertyManager::create($provider, $GLOBALS['BE_USER']),
                enum_exists(MfaViewType::class) ? MfaViewType::EDIT : 'edit',
            )
            ->getBody();

        self::assertStringContainsString('id="passkey-management-container"', $html);
        self::assertStringContainsString('id="passkey-count">2</span>', $html);
        self::assertMatchesRegularExpression('#data-remove-url="[^"]*/passkeys/manage/remove\?token=#', $html);
        self::assertStringContainsString('User Settings &gt; Passkeys shows the same list.', $html);
        self::assertStringContainsString('&quot;Save&quot; only stores the default provider setting', $html);
    }

    #[Test]
    public function theDescriptionOnTheOverviewCardTellsWhereToManageThePasskeys(): void
    {
        $description = $this
            ->get(MfaProviderRegistry::class)
            ->getProvider(PasskeyMfaProvider::IDENTIFIER)
            ->getDescription();

        self::assertStringContainsString(
            'The page "Edit / Change" of this provider lists your passkeys: add, rename or remove them there. In the overview, a star marks your default provider.',
            $GLOBALS['LANG']->sL($description),
        );
    }
}
