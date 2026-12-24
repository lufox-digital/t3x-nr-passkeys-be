<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Tests\Unit\UserSettings;

use Netresearch\NrPasskeysBe\Service\CredentialRepository;
use Netresearch\NrPasskeysBe\UserSettings\PasskeySettingsPanel;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use stdClass;
use TYPO3\CMS\Backend\Routing\UriBuilder;
use TYPO3\CMS\Core\Authentication\BackendUserAuthentication;
use TYPO3\CMS\Core\Authentication\Mfa\MfaProviderManifestInterface;
use TYPO3\CMS\Core\Authentication\Mfa\MfaProviderRegistry;
use TYPO3\CMS\Core\Http\Uri;
use TYPO3\CMS\Core\Localization\LanguageService;
use TYPO3\CMS\Core\Page\PageRenderer;
use TYPO3\CMS\Core\Utility\GeneralUtility;

use function in_array;
use function str_contains;
use function str_repeat;
use function strpos;
use function substr_count;

#[CoversClass(PasskeySettingsPanel::class)]
final class PasskeySettingsPanelTest extends TestCase
{
    private PageRenderer&MockObject $pageRenderer;

    private CredentialRepository&MockObject $credentialRepository;

    private UriBuilder&MockObject $uriBuilder;

    private PasskeySettingsPanel $subject;

    protected function setUp(): void
    {
        parent::setUp();
        $this->pageRenderer         = $this->createMock(PageRenderer::class);
        $this->credentialRepository = $this->createMock(CredentialRepository::class);
        $this->uriBuilder           = $this->createMock(UriBuilder::class);
        $this->uriBuilder
            ->method('buildUriFromRoute')
            ->willReturnCallback(
                static function (string $routeName): Uri {
                    $routeMap = [
                        'ajax_passkeys_manage_list'                 => '/typo3/ajax/passkeys/manage/list?token=test-token',
                        'ajax_passkeys_manage_registration_options' => '/typo3/ajax/passkeys/manage/registration/options?token=test-token',
                        'ajax_passkeys_manage_registration_verify'  => '/typo3/ajax/passkeys/manage/registration/verify?token=test-token',
                        'ajax_passkeys_manage_rename'               => '/typo3/ajax/passkeys/manage/rename?token=test-token',
                        'ajax_passkeys_manage_remove'               => '/typo3/ajax/passkeys/manage/remove?token=test-token',
                    ];

                    return new Uri($routeMap[$routeName] ?? '/typo3/unknown');
                },
            );
        $this->subject = new PasskeySettingsPanel();

        // Set up a valid encryptionKey so existing tests reach panel rendering
        $GLOBALS['TYPO3_CONF_VARS']['SYS']['encryptionKey'] = str_repeat('a', 64);

        // Set up language service mock
        $languageService = $this->createMock(LanguageService::class);
        $languageService
            ->method('sL')
            ->willReturnCallback(
                static function (string $key): string {
                    $map = [
                        'LLL:EXT:nr_passkeys_be/Resources/Private/Language/locallang.xlf:manage.info.passkeys'     => 'Passkeys replace your password with biometric or device-based authentication (fingerprint, face, security key). We recommend registering at least two passkeys for backup.',
                        'LLL:EXT:nr_passkeys_be/Resources/Private/Language/locallang.xlf:manage.title'             => 'Passkeys',
                        'LLL:EXT:nr_passkeys_be/Resources/Private/Language/locallang.xlf:manage.description'       => 'Manage your registered passkeys for passwordless login.',
                        'LLL:EXT:nr_passkeys_be/Resources/Private/Language/locallang.xlf:manage.add'               => 'Add Passkey',
                        'LLL:EXT:nr_passkeys_be/Resources/Private/Language/locallang.xlf:manage.label.name'        => 'Name',
                        'LLL:EXT:nr_passkeys_be/Resources/Private/Language/locallang.xlf:manage.label.created'     => 'Created',
                        'LLL:EXT:nr_passkeys_be/Resources/Private/Language/locallang.xlf:manage.label.lastUsed'    => 'Last Used',
                        'LLL:EXT:nr_passkeys_be/Resources/Private/Language/locallang.xlf:manage.label.actions'     => 'Actions',
                        'LLL:EXT:nr_passkeys_be/Resources/Private/Language/locallang.xlf:manage.warning.singleKey' => 'You only have one passkey registered. Consider adding a backup passkey.',
                        'LLL:EXT:nr_passkeys_be/Resources/Private/Language/locallang.xlf:manage.noPasskeys'        => 'No passkeys registered yet.',
                    ];

                    return $map[$key] ?? '';
                },
            );
        $GLOBALS['LANG'] = $languageService;
    }

    protected function tearDown(): void
    {
        GeneralUtility::purgeInstances();
        unset($GLOBALS['LANG'], $GLOBALS['BE_USER'], $GLOBALS['TYPO3_CONF_VARS']);
        parent::tearDown();
    }

    #[Test]
    public function renderReturnsEmptyStringWhenNoBackendUser(): void
    {
        unset($GLOBALS['BE_USER']);
        $result = $this->subject->render([]);
        self::assertSame('', $result);
    }

    #[Test]
    public function renderReturnsEmptyStringWhenBackendUserIsNotAuthentication(): void
    {
        $GLOBALS['BE_USER'] = new stdClass();
        $result             = $this->subject->render([]);
        self::assertSame('', $result);
    }

    #[Test]
    public function renderReturnsEmptyStringWhenUserUidIsZero(): void
    {
        $backendUser        = $this->createMock(BackendUserAuthentication::class);
        $backendUser->user  = ['uid' => 0];
        $GLOBALS['BE_USER'] = $backendUser;
        $result             = $this->subject->render([]);
        self::assertSame('', $result);
    }

    #[Test]
    public function renderReturnsHtmlWithPasskeyManagementContainer(): void
    {
        $this->setUpBackendUser(1);
        $this->registerDependencies();
        $this->credentialRepository
            ->method('countByBeUser')
            ->with(1)
            ->willReturn(3);
        $result = $this->subject->render([]);
        self::assertStringContainsString('id="passkey-management-container"', $result);
    }

    #[Test]
    public function renderLoadsJavaScriptModule(): void
    {
        $this->setUpBackendUser(1);
        $this->registerDependencies();
        $this->credentialRepository
            ->method('countByBeUser')
            ->willReturn(0);
        $this->pageRenderer
            ->expects(self::once())
            ->method('loadJavaScriptModule')
            ->with(
                '@netresearch/nr-passkeys-be/PasskeyManagement.js',
            );
        $this->subject->render([]);
    }

    #[Test]
    public function renderIncludesCorrectDataUrlAttributes(): void
    {
        $this->setUpBackendUser(1);
        $this->registerDependencies();
        $this->credentialRepository
            ->method('countByBeUser')
            ->willReturn(0);
        $result = $this->subject->render([]);
        self::assertStringContainsString('data-list-url="/typo3/ajax/passkeys/manage/list?token=test-token"', $result);
        self::assertStringContainsString(
            'data-register-options-url="/typo3/ajax/passkeys/manage/registration/options?token=test-token"',
            $result,
        );
        self::assertStringContainsString(
            'data-register-verify-url="/typo3/ajax/passkeys/manage/registration/verify?token=test-token"',
            $result,
        );
        self::assertStringContainsString(
            'data-rename-url="/typo3/ajax/passkeys/manage/rename?token=test-token"',
            $result,
        );
        self::assertStringContainsString(
            'data-remove-url="/typo3/ajax/passkeys/manage/remove?token=test-token"',
            $result,
        );
    }

    #[Test]
    public function renderShowsPasskeyCountFromRepository(): void
    {
        $this->setUpBackendUser(42);
        $this->registerDependencies();
        $this->credentialRepository
            ->expects(self::once())
            ->method('countByBeUser')
            ->with(42)
            ->willReturn(5);
        $result = $this->subject->render([]);
        self::assertStringContainsString('id="passkey-count"', $result);
        self::assertStringContainsString('>5<', $result);
    }

    #[Test]
    public function renderShowsWarningBadgeWhenNoPasskeys(): void
    {
        $this->setUpBackendUser(1);
        $this->registerDependencies();
        $this->credentialRepository
            ->method('countByBeUser')
            ->willReturn(0);
        $result = $this->subject->render([]);
        self::assertStringContainsString('badge-warning', $result);
    }

    #[Test]
    public function renderShowsInfoBadgeWhenSinglePasskey(): void
    {
        $this->setUpBackendUser(1);
        $this->registerDependencies();
        $this->credentialRepository
            ->method('countByBeUser')
            ->willReturn(1);
        $result = $this->subject->render([]);
        self::assertStringContainsString('badge-info', $result);
    }

    #[Test]
    public function renderShowsSuccessBadgeWhenMultiplePasskeys(): void
    {
        $this->setUpBackendUser(1);
        $this->registerDependencies();
        $this->credentialRepository
            ->method('countByBeUser')
            ->willReturn(2);
        $result = $this->subject->render([]);
        self::assertStringContainsString('badge-success', $result);
    }

    #[Test]
    public function renderIncludesTranslatedLabels(): void
    {
        $this->setUpBackendUser(1);
        $this->registerDependencies();
        $this->credentialRepository
            ->method('countByBeUser')
            ->willReturn(0);
        $result = $this->subject->render([]);
        self::assertStringContainsString('Passkeys', $result);
        self::assertStringContainsString('Manage your registered passkeys', $result);
        self::assertStringContainsString('Add Passkey', $result);
        self::assertStringContainsString('Name', $result);
        self::assertStringContainsString('Created', $result);
        self::assertStringContainsString('Last Used', $result);
        self::assertStringContainsString('Actions', $result);
    }

    #[Test]
    public function renderIncludesPasskeyTableStructure(): void
    {
        $this->setUpBackendUser(1);
        $this->registerDependencies();
        $this->credentialRepository
            ->method('countByBeUser')
            ->willReturn(0);
        $result = $this->subject->render([]);
        self::assertStringContainsString('id="passkey-list-table"', $result);
        self::assertStringContainsString('id="passkey-list-body"', $result);
        self::assertStringContainsString('id="passkey-add-btn"', $result);
        self::assertStringContainsString('id="passkey-single-warning"', $result);
        self::assertStringContainsString('id="passkey-empty"', $result);
    }

    #[Test]
    public function renderUsesFallbackWhenTranslationReturnsEmpty(): void
    {
        $this->setUpBackendUser(1);
        $this->registerDependencies();
        $this->credentialRepository
            ->method('countByBeUser')
            ->willReturn(0);

        // Override with a language service that returns empty strings
        $languageService = $this->createMock(LanguageService::class);
        $languageService
            ->method('sL')
            ->willReturn('');
        $GLOBALS['LANG'] = $languageService;
        $result          = $this->subject->render([]);

        // Fallback labels should be used
        self::assertStringContainsString('Passkeys', $result);
        self::assertStringContainsString('Add Passkey', $result);
    }

    #[Test]
    public function renderEscapesHtmlInTranslations(): void
    {
        $this->setUpBackendUser(1);
        $this->registerDependencies();
        $this->credentialRepository
            ->method('countByBeUser')
            ->willReturn(0);
        $languageService = $this->createMock(LanguageService::class);
        $languageService
            ->method('sL')
            ->willReturnCallback(
                static function (string $key): string {
                    if (str_contains($key, 'manage.title')) {
                        return '<script>alert("xss")</script>';
                    }

                    return 'safe';
                },
            );
        $GLOBALS['LANG'] = $languageService;
        $result          = $this->subject->render([]);
        self::assertStringNotContainsString('<script>', $result);
        self::assertStringContainsString('&lt;script&gt;', $result);
    }

    #[Test]
    public function renderReturnsWarningWhenEncryptionKeyTooShort(): void
    {
        $this->setUpBackendUser(1);
        $GLOBALS['TYPO3_CONF_VARS']['SYS']['encryptionKey'] = 'short';
        $result                                             = $this->subject->render([]);
        self::assertStringContainsString('callout callout-danger', $result);
        self::assertStringContainsString('encryption key', $result);
        self::assertStringNotContainsString('passkey-management-container', $result);
    }

    #[Test]
    public function renderReturnsWarningWhenEncryptionKeyMissing(): void
    {
        $this->setUpBackendUser(1);
        unset($GLOBALS['TYPO3_CONF_VARS']['SYS']['encryptionKey']);
        $result = $this->subject->render([]);
        self::assertStringContainsString('callout callout-danger', $result);
        self::assertStringNotContainsString('passkey-management-container', $result);
    }

    #[Test]
    public function renderProceedsNormallyWhenEncryptionKeyValid(): void
    {
        $this->setUpBackendUser(1);
        $this->registerDependencies();
        $GLOBALS['TYPO3_CONF_VARS']['SYS']['encryptionKey'] = str_repeat('a', 32);
        $this->credentialRepository
            ->method('countByBeUser')
            ->willReturn(0);
        $result = $this->subject->render([]);
        self::assertStringContainsString('passkey-management-container', $result);
        self::assertStringNotContainsString('callout callout-danger', $result);
    }

    #[Test]
    public function renderIncludesInfoBoxAboveManagementContainer(): void
    {
        $this->setUpBackendUser(1);
        $this->registerDependencies();
        $this->credentialRepository
            ->method('countByBeUser')
            ->willReturn(0);
        $result = $this->subject->render([]);
        self::assertStringContainsString('class="callout callout-info"', $result);
        self::assertStringContainsString('biometric or device-based authentication', $result);
        self::assertStringContainsString('at least two passkeys', $result);

        // Info box must appear BEFORE the management container
        $infoBoxPos   = strpos($result, 'class="callout callout-info"');
        $containerPos = strpos($result, 'id="passkey-management-container"');
        self::assertNotFalse($infoBoxPos);
        self::assertNotFalse($containerPos);
        self::assertLessThan($containerPos, $infoBoxPos);
    }

    #[Test]
    public function renderInfoBoxUsesTranslatedText(): void
    {
        $this->setUpBackendUser(1);
        $this->registerDependencies();
        $this->credentialRepository
            ->method('countByBeUser')
            ->willReturn(0);
        $result = $this->subject->render([]);

        // The mock returns the text from the map for manage.info.passkeys
        self::assertStringContainsString('We recommend registering at least two passkeys for backup', $result);
    }

    #[Test]
    public function renderInfoBoxEscapesHtmlInTranslation(): void
    {
        $this->setUpBackendUser(1);
        $this->registerDependencies();
        $this->credentialRepository
            ->method('countByBeUser')
            ->willReturn(0);
        $languageService = $this->createMock(LanguageService::class);
        $languageService
            ->method('sL')
            ->willReturnCallback(
                static function (string $key): string {
                    if (str_contains($key, 'manage.info.passkeys')) {
                        return '<img src=x onerror=alert(1)>';
                    }

                    return 'safe';
                },
            );
        $GLOBALS['LANG'] = $languageService;
        $result          = $this->subject->render([]);
        self::assertStringNotContainsString('<img src=x', $result);
        self::assertStringContainsString('&lt;img src=x', $result);
    }

    #[Test]
    public function renderInfoBoxUsesFallbackWhenTranslationEmpty(): void
    {
        $this->setUpBackendUser(1);
        $this->registerDependencies();
        $this->credentialRepository
            ->method('countByBeUser')
            ->willReturn(0);
        $languageService = $this->createMock(LanguageService::class);
        $languageService
            ->method('sL')
            ->willReturn('');
        $GLOBALS['LANG'] = $languageService;
        $result          = $this->subject->render([]);

        // Fallback text should be used
        self::assertStringContainsString('Passkeys replace your password', $result);
        self::assertStringContainsString('at least two passkeys for backup', $result);
    }

    #[Test]
    public function renderFallsBackGracefullyWhenLanguageServiceNotAvailable(): void
    {
        $this->setUpBackendUser(1);

        // Use a short encryptionKey to trigger the validation warning path
        $GLOBALS['TYPO3_CONF_VARS']['SYS']['encryptionKey'] = 'short';
        unset($GLOBALS['LANG']);

        // Without LanguageService, the translate trait returns the fallback string
        $result = $this->subject->render([]);
        self::assertStringContainsString('callout-danger', $result);
        self::assertStringContainsString('encryption key is missing', $result);
    }

    private function setUpBackendUser(int $uid, ?int $switchedFrom = null): void
    {
        $backendUser       = $this->createMock(BackendUserAuthentication::class);
        $backendUser->user = ['uid' => $uid];
        $backendUser
            ->method('getOriginalUserIdWhenInSwitchUserMode')
            ->willReturn($switchedFrom);
        $GLOBALS['BE_USER'] = $backendUser;
    }

    private function registerDependencies(): void
    {
        GeneralUtility::setSingletonInstance(PageRenderer::class, $this->pageRenderer);
        GeneralUtility::addInstance(CredentialRepository::class, $this->credentialRepository);
        GeneralUtility::setSingletonInstance(UriBuilder::class, $this->uriBuilder);
    }

    #[Test]
    public function panelUsesCoreCalloutsMutedTextAndAHeadingOneLevelBelowItsContext(): void
    {
        $html = $this->subject->buildHtml(
            1,
            ['list' => '/l', 'registerOptions' => '/o', 'registerVerify' => '/v', 'rename' => '/r', 'remove' => '/d'],
        );

        // .alert is Bootstrap markup; a module body uses core's callout.
        self::assertStringNotContainsString('class="alert', $html);
        self::assertStringContainsString('id="passkey-single-warning" class="callout callout-warning d-none"', $html);
        self::assertStringContainsString('id="passkey-empty" class="callout callout-info d-none"', $html);

        // text-body-secondary has no rule in core backend.css; text-muted has one in 12.4, 13.4 and 14.3.
        self::assertStringNotContainsString('text-body-secondary', $html);
        self::assertStringContainsString('<p class="text-muted">', $html);

        // One level below what precedes the panel: the v14 setup module's h2 tab heading, the h1 on v12/v13 (h4 skipped levels).
        self::assertMatchesRegularExpression(
            '#<' . PasskeySettingsPanel::headingTag() . '>[^<]*<span class="badge #',
            $html,
        );
        self::assertStringNotContainsString('<h4', $html);

        // Column headers name their column for assistive technology.
        self::assertSame(4, substr_count($html, '<th scope="col">'));
        self::assertStringNotContainsString('<th>', $html);
    }

    #[Test]
    public function mfaPageShowsThePanelBelowItsH1WithTextsForTheSecondFactor(): void
    {
        $this->setUpBackendUser(1);
        $this->registerDependencies();
        $this->credentialRepository
            ->method('countByBeUser')
            ->with(1)
            ->willReturn(2);
        $html = $this->subject->renderForMfaPage();

        self::assertMatchesRegularExpression(
            '#<h2>Passkeys <span class="badge badge-success" id="passkey-count">2</span></h2>#',
            $html,
        );
        self::assertStringContainsString('also your second factor after a password login', $html);
        self::assertStringContainsString(
            'While this provider is active, a password login can ask for a passkey.',
            $html,
        );

        // The save button of the core page looks like it stores a new passkey.
        self::assertStringContainsString(
            '<p id="passkey-save-notice">Adding, renaming or removing a passkey takes effect immediately. &quot;Save&quot; only stores the default provider setting of this page.</p>',
            $html,
        );

        // The core prints the description of the provider above the panel.
        self::assertStringNotContainsString('Passkeys replace your password', $html);
        self::assertStringNotContainsString('for passwordless login', $html);
    }

    #[Test]
    public function theNoticeAboutSaveIsOnlyWhereThePasskeysCanBeChangedNextToTheDefaultProviderSetting(): void
    {
        self::assertStringContainsString('passkey-save-notice', $this->buildVariant(true, false));
        self::assertStringNotContainsString('passkey-save-notice', $this->buildVariant(true, true));
        self::assertStringNotContainsString('passkey-save-notice', $this->buildVariant(false, false));
        self::assertStringNotContainsString('passkey-save-notice', $this->buildVariant(false, true));
    }

    /**
     * @return iterable<string, array{bool, bool}>
     */
    public static function panelVariants(): iterable
    {
        yield 'user settings' => [false, false];

        yield 'MFA page' => [true, false];

        yield 'MFA page, read-only' => [true, true];
    }

    #[Test]
    #[DataProvider('panelVariants')]
    public function noControlOfThePanelCanSubmitOrFillTheCoreForm(bool $onMfaPage, bool $readOnly): void
    {
        $html = $this->buildVariant($onMfaPage, $readOnly);

        self::assertSame(substr_count($html, '<button'), substr_count($html, '<button type="button"'));
        self::assertDoesNotMatchRegularExpression('#<(input|button|select|textarea)[^>]*\sname=#', $html);
        self::assertStringNotContainsString('<form', $html);
    }

    #[Test]
    public function theNameFieldHasAVisibleLabel(): void
    {
        self::assertMatchesRegularExpression(
            '#<label class="form-label" for="passkey-name-input">[^<]+</label>#',
            $this->buildVariant(true, false),
        );
    }

    #[Test]
    #[DataProvider('panelsInSwitchUserMode')]
    public function anAdministratorWhoSwitchedToTheUserSeesTheListWithoutControls(bool $onMfaPage): void
    {
        $this->setUpBackendUser(1, 5);
        $this->registerDependencies();
        $this->credentialRepository
            ->method('countByBeUser')
            ->willReturn(1);
        $html = $onMfaPage ? $this->subject->renderForMfaPage() : $this->subject->render([]);

        self::assertStringContainsString('data-read-only="true"', $html);
        self::assertStringContainsString('You switched to this user.', $html);
        self::assertStringContainsString('id="passkey-list-table"', $html);
        self::assertStringNotContainsString('<button', $html);
        self::assertStringNotContainsString('<input', $html);
        self::assertStringNotContainsString('Add a passkey', $html);
        self::assertSame(3, substr_count($html, '<th scope="col">'));
    }

    /**
     * @return iterable<string, array{bool}>
     */
    public static function panelsInSwitchUserMode(): iterable
    {
        yield 'user settings' => [false];

        yield 'MFA page' => [true];
    }

    #[Test]
    public function theUserSeesTheControlsAndNoNoticeAboutSwitching(): void
    {
        $this->setUpBackendUser(1);
        $this->registerDependencies();
        $html = $this->subject->renderForMfaPage();

        self::assertStringContainsString('data-read-only="false"', $html);
        self::assertStringContainsString('id="passkey-add-btn"', $html);
        self::assertStringNotContainsString('You switched to this user.', $html);
        self::assertSame(4, substr_count($html, '<th scope="col">'));
    }

    /**
     * @param list<string> $active Identifiers of the active providers
     */
    private function registry(array $active): MfaProviderRegistry
    {
        $registry = new MfaProviderRegistry();

        foreach (['totp', 'passkey'] as $identifier) {
            $provider = $this->createMock(MfaProviderManifestInterface::class);
            $provider
                ->method('getIdentifier')
                ->willReturn($identifier);
            $provider
                ->method('getTitle')
                ->willReturn('Title <' . $identifier . '>');
            $provider
                ->method('isActive')
                ->willReturn(in_array($identifier, $active, true));
            $registry->registerProvider($provider);
        }

        return $registry;
    }

    /**
     * @return iterable<string, array{list<string>, string, string}>
     */
    public static function defaultSecondFactors(): iterable
    {
        yield 'the chosen default' => [['totp', 'passkey'], 'passkey', 'Title <passkey>. TYPO3 asks for it first after a password login.'];

        yield 'no default chosen: the first active one' => [['totp', 'passkey'], '', 'none chosen. TYPO3 asks for Title <totp> first after a password login.'];

        yield 'the chosen default is no longer active' => [['totp'], 'passkey', 'none chosen. TYPO3 asks for Title <totp> first after a password login.'];

        yield 'no active provider' => [[], 'passkey', ''];
    }

    /**
     * @param list<string> $active
     */
    #[DataProvider('defaultSecondFactors')]
    #[Test]
    public function theDefaultSecondFactorIsTheProviderTheCoreAsksForFirst(
        array $active,
        string $default,
        string $expected,
    ): void {
        $backendUser     = $this->createMock(BackendUserAuthentication::class);
        $backendUser->uc = ['mfa' => ['defaultProvider' => $default]];

        self::assertSame($expected, $this->subject->defaultSecondFactorText($this->registry($active), $backendUser));
    }

    #[Test]
    public function theUserSettingsNameTheDefaultSecondFactor(): void
    {
        $this->setUpBackendUser(1);
        $GLOBALS['BE_USER']->uc = ['mfa' => ['defaultProvider' => 'passkey']];
        $this->registerDependencies();
        GeneralUtility::addInstance(MfaProviderRegistry::class, $this->registry(['totp', 'passkey']));

        self::assertStringContainsString(
            '<p id="passkey-default-second-factor"><strong>Default second factor:</strong> Title &lt;passkey&gt;. TYPO3 asks for it first after a password login.</p>',
            $this->subject->render([]),
        );
    }

    #[Test]
    public function thePanelNamesNoDefaultSecondFactorWithoutOneAndOnTheMfaPage(): void
    {
        self::assertStringNotContainsString('Default second factor', $this->buildVariant(false, false));
        self::assertStringNotContainsString(
            'Default second factor',
            $this->subject->buildHtml(
                1,
                [
                    'list'            => '/l',
                    'registerOptions' => '/o',
                    'registerVerify'  => '/v',
                    'rename'          => '/r',
                    'remove'          => '/d',
                ],
                true,
                defaultSecondFactor: 'Passkey',
            ),
        );
    }

    private function buildVariant(bool $onMfaPage, bool $readOnly): string
    {
        return $this->subject->buildHtml(
            1,
            ['list' => '/l', 'registerOptions' => '/o', 'registerVerify' => '/v', 'rename' => '/r', 'remove' => '/d'],
            $onMfaPage,
            $readOnly,
        );
    }

    /**
     * @return iterable<string, array{int, string}>
     */
    public static function headingLevels(): iterable
    {
        yield 'TYPO3 12: follows the h1' => [12, 'h2'];

        yield 'TYPO3 13: follows the h1' => [13, 'h2'];

        yield 'TYPO3 14: follows the tab h2' => [14, 'h3'];
    }

    #[Test]
    #[DataProvider('headingLevels')]
    public function panelHeadingIsOneLevelBelowWhatPrecedesItOnEachVersion(int $major, string $expected): void
    {
        self::assertSame($expected, PasskeySettingsPanel::headingTagFor($major));
    }
}
