<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Tests\Unit\Controller;

use Netresearch\NrPasskeysBe\Configuration\ExtensionConfiguration as ExtensionConfigurationVO;
use Netresearch\NrPasskeysBe\Controller\AdminModuleController;
use Netresearch\NrPasskeysBe\Controller\MfaDiagnosisViewBuilder;
use Netresearch\NrPasskeysBe\Controller\MfaFixViewBuilder;
use Netresearch\NrPasskeysBe\Domain\Dto\AdoptionStats;
use Netresearch\NrPasskeysBe\Domain\Dto\GroupEnforcementInfo;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaDiagnosis;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaFixOutcome;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaFixPlan;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaFixResult;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaGroupSettings;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaProviderInfo;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaSetting;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaSystemPolicy;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaTsConfig;
use Netresearch\NrPasskeysBe\Domain\Dto\UserPasskeyStatus;
use Netresearch\NrPasskeysBe\Domain\Enum\MfaFixDisposition;
use Netresearch\NrPasskeysBe\Domain\Enum\MfaFixTarget;
use Netresearch\NrPasskeysBe\Service\AdoptionStatsService;
use Netresearch\NrPasskeysBe\Service\ExtensionConfigurationService;
use Netresearch\NrPasskeysBe\Service\MfaDiagnosisService;
use Netresearch\NrPasskeysBe\Service\MfaFixApplier;
use Netresearch\NrPasskeysBe\Service\MfaFixPlanner;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ServerRequestInterface;
use RuntimeException;
use TYPO3\CMS\Backend\Routing\UriBuilder;
use TYPO3\CMS\Backend\Template\Components\ButtonBar;
use TYPO3\CMS\Backend\Template\Components\Buttons\LinkButton;
use TYPO3\CMS\Backend\Template\Components\ComponentFactory;
use TYPO3\CMS\Backend\Template\Components\DocHeaderComponent;
use TYPO3\CMS\Backend\Template\Components\Menu\Menu;
use TYPO3\CMS\Backend\Template\Components\Menu\MenuItem;
use TYPO3\CMS\Backend\Template\Components\MenuRegistry;
use TYPO3\CMS\Backend\Template\ModuleTemplate;
use TYPO3\CMS\Backend\Template\ModuleTemplateFactory;
use TYPO3\CMS\Core\Authentication\BackendUserAuthentication;
use TYPO3\CMS\Core\FormProtection\AbstractFormProtection;
use TYPO3\CMS\Core\FormProtection\FormProtectionFactory;
use TYPO3\CMS\Core\Http\HtmlResponse;
use TYPO3\CMS\Core\Imaging\Icon;
use TYPO3\CMS\Core\Imaging\IconFactory;
use TYPO3\CMS\Core\Localization\LanguageService;
use TYPO3\CMS\Core\Page\PageRenderer;
use TYPO3\CMS\Core\Utility\GeneralUtility;

use function array_column;
use function array_filter;
use function array_key_exists;
use function array_values;
use function class_exists;
use function is_array;

#[CoversClass(AdminModuleController::class)]
final class AdminModuleControllerTest extends TestCase
{
    private AdminModuleController $subject;

    private ModuleTemplateFactory&MockObject $moduleTemplateFactory;

    private AdoptionStatsService&MockObject $adoptionStatsService;

    private ExtensionConfigurationService&MockObject $configService;

    private IconFactory&MockObject $iconFactory;

    private PageRenderer&MockObject $pageRenderer;

    private UriBuilder&MockObject $uriBuilder;

    private MfaDiagnosisService&MockObject $mfaDiagnosisService;

    /**
     * @var list<Menu>
     */
    private array $addedMenus = [];

    protected function setUp(): void
    {
        parent::setUp();
        $this->moduleTemplateFactory = $this->createMock(ModuleTemplateFactory::class);
        $this->adoptionStatsService  = $this->createMock(AdoptionStatsService::class);
        $this->configService         = $this->createMock(ExtensionConfigurationService::class);
        $this->configService
            ->method('getConfiguration')
            ->willReturn(new ExtensionConfigurationVO());
        $this->configService
            ->method('getEffectiveRpId')
            ->willReturn('localhost');
        $this->iconFactory = $this->createMock(IconFactory::class);
        $this->iconFactory
            ->method('getIcon')
            ->willReturn($this->createMock(Icon::class));
        $this->pageRenderer = $this->createMock(PageRenderer::class);
        $this->uriBuilder   = $this->createMock(UriBuilder::class);
        $this->uriBuilder
            ->method('buildUriFromRoute')
            ->willReturn('/typo3/record/edit?mocked=1');
        $this->subject = new AdminModuleController(
            $this->moduleTemplateFactory,
            $this->adoptionStatsService,
            $this->configService,
            $this->iconFactory,
            $this->pageRenderer,
            $this->uriBuilder,
            $this->mfaDiagnosisService = $this->createMock(MfaDiagnosisService::class),
            new MfaDiagnosisViewBuilder($this->uriBuilder),
            new MfaFixPlanner(),
            $this->createStub(MfaFixApplier::class),
            new MfaFixViewBuilder($this->uriBuilder),
            $this->createStub(FormProtectionFactory::class),
        );
    }

    /**
     * Create a ModuleTemplate mock with DocHeader menu chain set up.
     */
    private function createModuleTemplateMock(): ModuleTemplate&MockObject
    {
        $menuItem = $this->createMock(MenuItem::class);
        $menuItem
            ->method('setTitle')
            ->willReturnSelf();
        $menuItem
            ->method('setHref')
            ->willReturnSelf();
        $menuItem
            ->method('setActive')
            ->willReturnSelf();
        $menu = $this->createMock(Menu::class);
        $menu
            ->method('setIdentifier')
            ->willReturnSelf();
        $menuLabel = '';
        $menu
            ->method('setLabel')
            ->willReturnCallback(
                static function (string $label) use (&$menuLabel, $menu): Menu {
                    $menuLabel = $label;

                    return $menu;
                },
            );
        $menu
            ->method('getLabel')
            ->willReturnCallback(
                // By reference: an arrow function would capture the empty initial value.
                static function () use (&$menuLabel): string {
                    return $menuLabel;
                },
            );
        $menu
            ->method('makeMenuItem')
            ->willReturn($menuItem);
        $menuRegistry = $this->createMock(MenuRegistry::class);
        $menuRegistry
            ->method('makeMenu')
            ->willReturn($menu);
        $menuRegistry
            ->method('addMenu')
            ->willReturnCallback(
                // addMenu() returns the registry on 14 and nothing on 12/13.
                function (Menu $added) use ($menuRegistry): MenuRegistry {
                    $this->addedMenus[] = $added;

                    return $menuRegistry;
                },
            );
        $linkButton = $this->createMock(LinkButton::class);
        $linkButton
            ->method('setHref')
            ->willReturnSelf();
        $linkButton
            ->method('setTitle')
            ->willReturnSelf();
        $linkButton
            ->method('setIcon')
            ->willReturnSelf();
        $linkButton
            ->method('setShowLabelText')
            ->willReturnSelf();
        $buttonBar = $this->createMock(ButtonBar::class);
        $buttonBar
            ->method('makeLinkButton')
            ->willReturn($linkButton);

        // TYPO3 v14+: the controller resolves the docheader components via
        // ComponentFactory (GeneralUtility::makeInstance). Queue a mock returning the
        // same component doubles. On v12/v13 the class is absent and the make* mocks
        // above are used instead.
        if (class_exists(ComponentFactory::class)) {
            $componentFactory = $this->createMock(ComponentFactory::class);
            $componentFactory
                ->method('createMenu')
                ->willReturn($menu);
            $componentFactory
                ->method('createMenuItem')
                ->willReturn($menuItem);
            $componentFactory
                ->method('createLinkButton')
                ->willReturn($linkButton);
            GeneralUtility::addInstance(ComponentFactory::class, $componentFactory);
        }

        $docHeader = $this->createMock(DocHeaderComponent::class);
        $docHeader
            ->method('getMenuRegistry')
            ->willReturn($menuRegistry);
        $docHeader
            ->method('getButtonBar')
            ->willReturn($buttonBar);
        $moduleTemplate = $this->createMock(ModuleTemplate::class);
        $moduleTemplate
            ->method('getDocHeaderComponent')
            ->willReturn($docHeader);

        return $moduleTemplate;
    }

    protected function tearDown(): void
    {
        unset($GLOBALS['LANG'], $GLOBALS['BE_USER']);
        GeneralUtility::purgeInstances();
        parent::tearDown();
    }

    #[Test]
    public function dashboardActionPassesStatsToView(): void
    {
        $stats = new AdoptionStats(totalUsers: 10, usersWithPasskeys: 6, groups: [], usersWithoutPasskeys: []);
        $this->adoptionStatsService
            ->expects(self::once())
            ->method('getStats')
            ->willReturn($stats);
        $moduleTemplate = $this->createModuleTemplateMock();
        $moduleTemplate
            ->expects(self::once())
            ->method('setTitle')
            ->with('Passkey Management');
        $moduleTemplate
            ->expects(self::once())
            ->method('assignMultiple')
            ->with(
                self::callback(
                    static fn (
                        array $variables,
                    ): bool => $variables['totalUsers'] === 10 && $variables['usersWithPasskeys'] === 6 && $variables['adoptionPercentage'] === 60.0 && $variables['groups'] === [] && $variables['usersWithoutPasskeys'] === [] && is_array($variables['enforcementLevels']) && isset($variables['enforcementLevels']['off']) && isset($variables['enforcementLevels']['encourage']) && isset($variables['enforcementLevels']['required']) && isset($variables['enforcementLevels']['enforced']) && array_key_exists('helpUrl', $variables) && array_key_exists('configRpId', $variables) && array_key_exists('isNewInstallation', $variables),
                ),
            );
        $expectedResponse = new HtmlResponse('<html></html>');
        $moduleTemplate
            ->expects(self::once())
            ->method('renderResponse')
            ->with('AdminModule/Dashboard')
            ->willReturn(
                $expectedResponse,
            );
        $this->moduleTemplateFactory
            ->expects(self::once())
            ->method('create')
            ->willReturn($moduleTemplate);
        $this->pageRenderer
            ->expects(self::once())
            ->method('loadJavaScriptModule')
            ->with(
                '@netresearch/nr-passkeys-be/PasskeyDashboard.js',
            );
        $this->pageRenderer
            ->expects(self::once())
            ->method('addInlineLanguageLabelFile')
            ->with(
                'EXT:nr_passkeys_be/Resources/Private/Language/locallang.xlf',
                'js.',
            );
        $request  = $this->createMock(ServerRequestInterface::class);
        $response = $this->subject->dashboardAction($request);
        self::assertSame($expectedResponse, $response);
    }

    #[Test]
    public function dashboardActionAssignsInvalidRelatedOrigins(): void
    {
        $configService = $this->createMock(ExtensionConfigurationService::class);
        $configService
            ->method('getConfiguration')
            ->willReturn(
                new ExtensionConfigurationVO(relatedOrigins: 'https://example.org,example.net,https://example.com/typo3'),
            );
        $configService
            ->method('getEffectiveRpId')
            ->willReturn('localhost');
        $subject = new AdminModuleController(
            $this->moduleTemplateFactory,
            $this->adoptionStatsService,
            $configService,
            $this->iconFactory,
            $this->pageRenderer,
            $this->uriBuilder,
            $this->mfaDiagnosisService,
            new MfaDiagnosisViewBuilder($this->uriBuilder),
            new MfaFixPlanner(),
            $this->createStub(MfaFixApplier::class),
            new MfaFixViewBuilder($this->uriBuilder),
            $this->createStub(FormProtectionFactory::class),
        );
        $this->adoptionStatsService
            ->method('getStats')
            ->willReturn(
                new AdoptionStats(totalUsers: 0, usersWithPasskeys: 0, groups: [], usersWithoutPasskeys: []),
            );
        $capturedVariables = [];
        $moduleTemplate    = $this->createModuleTemplateMock();
        $moduleTemplate
            ->method('assignMultiple')
            ->willReturnCallback(
                static function (array $vars) use (&$capturedVariables, $moduleTemplate): ModuleTemplate {
                    $capturedVariables = $vars;

                    return $moduleTemplate;
                },
            );
        $moduleTemplate
            ->method('renderResponse')
            ->willReturn(new HtmlResponse('<html></html>'));
        $this->moduleTemplateFactory
            ->method('create')
            ->willReturn($moduleTemplate);
        $subject->dashboardAction($this->createMock(ServerRequestInterface::class));

        self::assertSame(['example.net', 'https://example.com/typo3'], $capturedVariables['invalidRelatedOrigins']);
    }

    #[Test]
    public function dashboardActionFlattensGroupData(): void
    {
        $group = new GroupEnforcementInfo(
            uid: 5,
            title: 'Editors',
            enforcement: 'encourage',
            gracePeriodDays: 14,
            totalUsers: 8,
            usersWithPasskeys: 3,
        );
        $user = new UserPasskeyStatus(
            uid: 42,
            username: 'editor',
            realName: 'Test Editor',
            groups: '5',
            gracePeriodStart: 1700000000,
            gracePeriodRemainingDays: 7,
        );
        $stats = new AdoptionStats(totalUsers: 10, usersWithPasskeys: 6, groups: [$group], usersWithoutPasskeys: [$user]);
        $this->adoptionStatsService
            ->method('getStats')
            ->willReturn($stats);
        $capturedVariables = [];
        $moduleTemplate    = $this->createModuleTemplateMock();
        $moduleTemplate->method('setTitle');
        $moduleTemplate
            ->method('assignMultiple')
            ->willReturnCallback(
                static function (array $vars) use (&$capturedVariables, $moduleTemplate): ModuleTemplate {
                    $capturedVariables = $vars;

                    return $moduleTemplate;
                },
            );
        $moduleTemplate
            ->method('renderResponse')
            ->willReturn(new HtmlResponse('<html></html>'));
        $this->moduleTemplateFactory
            ->method('create')
            ->willReturn($moduleTemplate);
        $request = $this->createMock(ServerRequestInterface::class);
        $this->subject->dashboardAction($request);

        // Verify group data is flattened to arrays
        self::assertCount(1, $capturedVariables['groups']);
        $groupData = $capturedVariables['groups'][0];
        self::assertSame(5, $groupData['uid']);
        self::assertSame('Editors', $groupData['title']);
        self::assertSame('encourage', $groupData['enforcement']);
        self::assertSame(14, $groupData['gracePeriodDays']);
        self::assertSame(8, $groupData['totalUsers']);
        self::assertSame(3, $groupData['usersWithPasskeys']);
        self::assertSame(37.5, $groupData['adoptionPercentage']);

        // Verify user data is flattened to arrays
        self::assertCount(1, $capturedVariables['usersWithoutPasskeys']);
        $userData = $capturedVariables['usersWithoutPasskeys'][0];
        self::assertSame(42, $userData['uid']);
        self::assertSame('editor', $userData['username']);
        self::assertSame('Test Editor', $userData['realName']);
        self::assertSame('5', $userData['groups']);
        self::assertSame(1700000000, $userData['gracePeriodStart']);
        self::assertSame(7, $userData['gracePeriodRemainingDays']);
        self::assertSame(0, $userData['nudgeUntil']);
        self::assertFalse($userData['hasActiveNudge']);
        self::assertArrayHasKey('editUrl', $userData);
        self::assertIsString($userData['editUrl']);
    }

    #[Test]
    public function helpActionRendersHelpTemplate(): void
    {
        $moduleTemplate = $this->createModuleTemplateMock();
        $moduleTemplate
            ->expects(self::once())
            ->method('setTitle')
            ->with('Passkey Management – Help');
        $moduleTemplate
            ->expects(self::once())
            ->method('assignMultiple')
            ->with(
                self::callback(static fn (array $vars): bool => array_key_exists('dashboardUrl', $vars)),
            )
            ->willReturnSelf();
        $expectedResponse = new HtmlResponse('<html></html>');
        $moduleTemplate
            ->expects(self::once())
            ->method('renderResponse')
            ->with('AdminModule/Help')
            ->willReturn(
                $expectedResponse,
            );
        $this->moduleTemplateFactory
            ->expects(self::once())
            ->method('create')
            ->willReturn($moduleTemplate);
        $request  = $this->createMock(ServerRequestInterface::class);
        $response = $this->subject->helpAction($request);
        self::assertSame($expectedResponse, $response);
    }

    #[Test]
    public function mfaActionRendersMfaTemplateWithTheDiagnosis(): void
    {
        $policy = new MfaSystemPolicy(
            requireMfa: MfaSetting::fromValues('BE/requireMfa', '0', '0', ['runtime' => '0']),
            recommendedMfaProvider: MfaSetting::fromValues('BE/recommendedMfaProvider', 'totp', 'totp', ['runtime' => 'totp']),
            extensionSettings: [],
            skipMfaOnPasskeyAuth: true,
            providers: [],
        );
        $this->mfaDiagnosisService
            ->expects(self::once())
            ->method('diagnose')
            ->willReturn(
                new MfaDiagnosis($policy, [], [], 3),
            );
        $captured       = [];
        $moduleTemplate = $this->createModuleTemplateMock();
        $moduleTemplate
            ->expects(self::once())
            ->method('setTitle')
            ->with('Passkey Management – MFA');
        $moduleTemplate
            ->method('assignMultiple')
            ->willReturnCallback(
                static function (array $vars) use (&$captured, $moduleTemplate): ModuleTemplate {
                    $captured = $vars;

                    return $moduleTemplate;
                },
            );
        $expectedResponse = new HtmlResponse('<html></html>');
        $moduleTemplate
            ->expects(self::once())
            ->method('renderResponse')
            ->with('AdminModule/Mfa')
            ->willReturn(
                $expectedResponse,
            );
        $this->moduleTemplateFactory
            ->method('create')
            ->willReturn($moduleTemplate);

        $response = $this->subject->mfaAction($this->createMock(ServerRequestInterface::class));

        self::assertSame($expectedResponse, $response);
        self::assertSame([], $captured['conflicts'] ?? null);
        self::assertSame(3, $captured['evaluatedUsers'] ?? null);
        self::assertFalse($captured['passkeyProviderRegistered'] ?? null);
    }

    #[Test]
    public function aConfirmationWithAnInvalidFormTokenWritesNothingAndShowsThePreviewAgain(): void
    {
        $applier = $this->createMock(MfaFixApplier::class);
        $applier
            ->method('isSettingsWritable')
            ->willReturn(true);
        $applier
            ->expects(self::never())
            ->method('apply');
        $captured = $this->confirmMfaFix($applier, false);

        self::assertTrue($captured['invalidToken'] ?? null);
        self::assertSame('test-form-token', $captured['formToken'] ?? null);
    }

    #[Test]
    public function aConfirmationWithAValidFormTokenHandsThePreviewedFingerprintToTheApplier(): void
    {
        $applier = $this->createMock(MfaFixApplier::class);
        $applier
            ->method('isSettingsWritable')
            ->willReturn(true);
        $applier
            ->expects(self::once())
            ->method('apply')
            ->with(
                self::isInstanceOf(MfaFixPlan::class),
                'previewed-fingerprint',
                self::isInstanceOf(BackendUserAuthentication::class),
            )
            ->willReturnCallback(static fn (MfaFixPlan $plan): MfaFixResult => MfaFixResult::stale($plan));
        $captured = $this->confirmMfaFix($applier, true);

        self::assertFalse($captured['invalidToken'] ?? null);
        self::assertTrue($captured['stale'] ?? null);
    }

    #[Test]
    public function anAdministratorWhoIsNoSystemMaintainerSeesTheSettingsDenied(): void
    {
        $applier = $this->createMock(MfaFixApplier::class);
        $applier
            ->method('isSettingsWritable')
            ->willReturn(true);
        $applier
            ->expects(self::never())
            ->method('apply');
        $captured = $this->confirmMfaFix($applier, false, false);
        $changes  = $captured['changes'] ?? null;
        self::assertIsArray($changes);
        $settings = array_values(
            array_filter(
                $changes,
                static fn (
                    mixed $row,
                ): bool => is_array($row) && ($row['target'] ?? '') === MfaFixTarget::SystemSetting->value,
            ),
        );

        self::assertNotSame([], $settings);

        foreach ($settings as $row) {
            self::assertSame(MfaFixDisposition::Denied->value, $row['disposition'] ?? null);
        }
    }

    /**
     * Post a confirmation of the goal "second factor" and return the
     * variables of the preview the controller renders.
     *
     * @return array<string, mixed>
     */
    private function confirmMfaFix(MfaFixApplier $applier, bool $tokenValid, bool $isSystemMaintainer = true): array
    {
        $backendUser = $this->createStub(BackendUserAuthentication::class);
        $backendUser
            ->method('isAdmin')
            ->willReturn(true);
        $backendUser
            ->method('isSystemMaintainer')
            ->willReturn($isSystemMaintainer);
        $GLOBALS['BE_USER'] = $backendUser;
        $formProtection     = $this->createMock(AbstractFormProtection::class);
        $formProtection
            ->expects(self::once())
            ->method('validateToken')
            ->with(
                'posted-form-token',
                'nrPasskeysMfaFix',
                'apply',
            )
            ->willReturn($tokenValid);
        $formProtection
            ->method('generateToken')
            ->willReturn('test-form-token');
        $formProtectionFactory = $this->createStub(FormProtectionFactory::class);
        $formProtectionFactory
            ->method('createFromRequest')
            ->willReturn($formProtection);
        $this->mfaDiagnosisService
            ->method('diagnose')
            ->willReturn(
                new MfaDiagnosis(
                    new MfaSystemPolicy(
                        requireMfa: MfaSetting::fromValues('BE/requireMfa', '0', '0', ['runtime' => '0']),
                        recommendedMfaProvider: MfaSetting::fromValues('BE/recommendedMfaProvider', 'totp', 'totp', ['runtime' => 'totp']),
                        extensionSettings: [],
                        skipMfaOnPasskeyAuth: true,
                        providers: ['passkey' => new MfaProviderInfo('passkey', 'Passkey', true)],
                    ),
                    [],
                    [],
                    0,
                ),
            );
        $captured       = [];
        $moduleTemplate = $this->createModuleTemplateMock();
        $moduleTemplate
            ->method('assignMultiple')
            ->willReturnCallback(
                static function (array $vars) use (&$captured, $moduleTemplate): ModuleTemplate {
                    $captured = $vars;

                    return $moduleTemplate;
                },
            );
        $moduleTemplate
            ->expects(self::once())
            ->method('renderResponse')
            ->with('AdminModule/MfaFix')
            ->willReturn(
                new HtmlResponse(''),
            );
        $this->moduleTemplateFactory
            ->method('create')
            ->willReturn($moduleTemplate);
        $request = $this->createStub(ServerRequestInterface::class);
        $request
            ->method('getParsedBody')
            ->willReturn(
                ['goal' => 'secondFactor', 'formToken' => 'posted-form-token', 'fingerprint' => 'previewed-fingerprint'],
            );
        $subject = new AdminModuleController(
            $this->moduleTemplateFactory,
            $this->adoptionStatsService,
            $this->configService,
            $this->iconFactory,
            $this->pageRenderer,
            $this->uriBuilder,
            $this->mfaDiagnosisService,
            new MfaDiagnosisViewBuilder($this->uriBuilder),
            new MfaFixPlanner(),
            $applier,
            new MfaFixViewBuilder($this->uriBuilder),
            $formProtectionFactory,
        );

        $subject->mfaFixApplyAction($request);

        return $captured;
    }

    #[Test]
    public function mfaFixActionPreviewsTheGoalOfTheQueryParametersOfALink(): void
    {
        $captured = [];
        $subject  = $this->mfaFixSubject($captured, $this->createStub(MfaFixApplier::class));
        $request  = $this->createStub(ServerRequestInterface::class);
        $request
            ->method('getMethod')
            ->willReturn('GET');
        $request
            ->method('getQueryParams')
            ->willReturn(
                ['goal' => 'enforcement', 'groupUid' => '10', 'level' => 'required', 'graceDays' => '7'],
            );
        $request
            ->method('getParsedBody')
            ->willReturn(['goal' => 'secondFactor']);

        $response = $subject->mfaFixAction($request);

        self::assertSame('<mfa-fix>', (string) $response->getBody());
        self::assertSame('enforcement', $captured['goal'] ?? null);
        self::assertSame(
            ['goal' => 'enforcement', 'groupUid' => 10, 'level' => 'required', 'graceDays' => 7],
            $captured['request'] ?? null,
        );
        self::assertSame('test-form-token', $captured['formToken'] ?? null);
        self::assertTrue($captured['canApply'] ?? null);
        self::assertSame(2, $captured['writableCount'] ?? null);
        self::assertFalse($captured['stale'] ?? null);
        self::assertFalse($captured['invalidToken'] ?? null);
        self::assertSame(
            ['passkey_enforcement', 'passkey_grace_period_days'],
            array_column($captured['changes'] ?? [], 'setting'),
        );
    }

    #[Test]
    public function mfaFixActionLoadsTheModuleThatBindsTheGracePeriodBoundsToTheLevel(): void
    {
        $captured = [];
        $this->pageRenderer
            ->expects(self::once())
            ->method('loadJavaScriptModule')
            ->with(
                '@netresearch/nr-passkeys-be/MfaFix.js',
            );
        $subject = $this->mfaFixSubject($captured, $this->createStub(MfaFixApplier::class));
        $request = $this->createStub(ServerRequestInterface::class);
        $request
            ->method('getMethod')
            ->willReturn('GET');
        $request
            ->method('getQueryParams')
            ->willReturn(['goal' => 'enforcement']);

        $subject->mfaFixAction($request);
    }

    #[Test]
    public function mfaFixActionPreviewsTheGoalOfTheFormWhenTheGoalFormWasPosted(): void
    {
        $captured = [];
        $subject  = $this->mfaFixSubject($captured, $this->createStub(MfaFixApplier::class));
        $request  = $this->createStub(ServerRequestInterface::class);
        $request
            ->method('getMethod')
            ->willReturn('POST');
        $request
            ->method('getQueryParams')
            ->willReturn(['goal' => 'secondFactor']);
        $request
            ->method('getParsedBody')
            ->willReturn(
                ['goal' => 'enforcement', 'groupUid' => '10', 'level' => 'enforced'],
            );

        $subject->mfaFixAction($request);

        self::assertSame('enforcement', $captured['goal'] ?? null);
        self::assertSame(['passkey_enforcement'], array_column($captured['changes'] ?? [], 'setting'));
    }

    #[Test]
    public function mfaFixActionPreviewsTheSecondFactorWhenThePostHasNoFormBody(): void
    {
        $captured = [];
        $subject  = $this->mfaFixSubject($captured, $this->createStub(MfaFixApplier::class));
        $request  = $this->createStub(ServerRequestInterface::class);
        $request
            ->method('getMethod')
            ->willReturn('POST');
        $request
            ->method('getParsedBody')
            ->willReturn(null);

        $subject->mfaFixAction($request);

        self::assertSame('secondFactor', $captured['goal'] ?? null);
        self::assertSame('systemSetting', ($captured['changes'][0] ?? [])['target'] ?? null);
    }

    #[Test]
    public function mfaFixActionNeedsASignedInBackendUser(): void
    {
        unset($GLOBALS['BE_USER']);
        $captured = [];
        $subject  = $this->mfaFixSubject($captured, $this->createStub(MfaFixApplier::class), withBackendUser: false);
        $request  = $this->createStub(ServerRequestInterface::class);
        $request
            ->method('getMethod')
            ->willReturn('GET');
        $request
            ->method('getQueryParams')
            ->willReturn([]);

        $this->expectException(RuntimeException::class);
        $this->expectExceptionCode(1766180001);

        $subject->mfaFixAction($request);
    }

    #[Test]
    public function aConfirmedFixKeepsItsResultInTheSessionAndRedirectsToTheResultPage(): void
    {
        $applier = $this->createMock(MfaFixApplier::class);
        $applier
            ->method('isSettingsWritable')
            ->willReturn(true);
        $applier
            ->expects(self::once())
            ->method('apply')
            ->willReturnCallback(
                static fn (
                    MfaFixPlan $plan,
                ): MfaFixResult => MfaFixResult::applied($plan, [new MfaFixOutcome($plan->changes[0], true)]),
            );
        $captured = [];
        $subject  = $this->mfaFixSubject(
            $captured,
            $applier,
            backendUserMock: $backendUser = $this->createMock(BackendUserAuthentication::class),
        );
        $backendUser
            ->method('isAdmin')
            ->willReturn(true);
        $backendUser
            ->method('isSystemMaintainer')
            ->willReturn(true);
        $stored = [];
        $backendUser
            ->expects(self::once())
            ->method('setAndSaveSessionData')
            ->willReturnCallback(
                static function (string $key, mixed $data) use (&$stored): void {
                    $stored = [$key, $data];
                },
            );
        $request = $this->createStub(ServerRequestInterface::class);
        $request
            ->method('getParsedBody')
            ->willReturn(
                ['goal' => 'secondFactor', 'formToken' => 'posted-form-token', 'fingerprint' => 'previewed-fingerprint'],
            );

        $response = $subject->mfaFixApplyAction($request);

        self::assertSame(303, $response->getStatusCode());
        self::assertSame('/route/admin_passkeys.mfaFixResult', $response->getHeaderLine('Location'));
        self::assertSame('nr_passkeys_be_mfa_fix_result', $stored[0] ?? null);
        self::assertIsArray($stored[1] ?? null);
        self::assertCount(1, $stored[1]);
        self::assertSame('BE/recommendedMfaProvider', $stored[1][0]['setting'] ?? null);
        self::assertSame('1', $stored[1][0]['writtenFlag'] ?? null);
        self::assertSame([], $captured, 'No preview is rendered after a confirmation that was applied.');
    }

    #[Test]
    public function theResultPageShowsTheKeptRowsOnceAndClearsThem(): void
    {
        $rows = [['setting' => 'BE/recommendedMfaProvider', 'writtenFlag' => '1']];
        $this->mfaDiagnosisService
            ->method('diagnose')
            ->willReturn(
                self::diagnosisWithRecommendedProvider('passkey', ['stored' => 'passkey']),
            );
        $backendUser = $this->createMock(BackendUserAuthentication::class);
        $backendUser
            ->method('getSessionData')
            ->with('nr_passkeys_be_mfa_fix_result')
            ->willReturn($rows);
        $backendUser
            ->expects(self::once())
            ->method('setAndSaveSessionData')
            ->with(
                'nr_passkeys_be_mfa_fix_result',
                null,
            );
        $GLOBALS['BE_USER'] = $backendUser;
        $captured           = [];
        $moduleTemplate     = $this->createModuleTemplateMock();
        $moduleTemplate
            ->expects(self::once())
            ->method('setTitle')
            ->with('Passkey Management – MFA changes applied');
        $moduleTemplate
            ->method('assignMultiple')
            ->willReturnCallback(
                static function (array $vars) use (&$captured, $moduleTemplate): ModuleTemplate {
                    $captured = $vars;

                    return $moduleTemplate;
                },
            );
        $expectedResponse = new HtmlResponse('<result-page>');
        $moduleTemplate
            ->expects(self::once())
            ->method('renderResponse')
            ->with('AdminModule/MfaFixResult')
            ->willReturn(
                $expectedResponse,
            );
        $this->moduleTemplateFactory
            ->method('create')
            ->willReturn($moduleTemplate);

        $response = $this->subject->mfaFixResultAction($this->createStub(ServerRequestInterface::class));

        self::assertSame($expectedResponse, $response);
        self::assertSame($rows, $captured['rows'] ?? null);
        self::assertSame('/typo3/record/edit?mocked=1', $captured['mfaUrl'] ?? null);
    }

    #[Test]
    public function theResultPageReportsAWrittenSettingThatALaterFileStillOverrides(): void
    {
        $rows = [
            [
                'written'     => true,
                'writtenFlag' => '1',
                'status'      => 'Written',
                'badgeClass'  => 'badge-success',
                'reason'      => '',
                'target'      => 'systemSetting',
                'setting'     => 'BE/recommendedMfaProvider',
                'newValue'    => 'passkey',
                'snippet'     => '',
            ],
        ];
        $backendUser = $this->createStub(BackendUserAuthentication::class);
        $backendUser
            ->method('getSessionData')
            ->willReturn($rows);
        $GLOBALS['BE_USER'] = $backendUser;

        // The request after the redirect: settings.php holds the passkey, additional.php sets TOTP again.
        $this->mfaDiagnosisService
            ->method('diagnose')
            ->willReturn(
                self::diagnosisWithRecommendedProvider('totp', ['runtime' => 'totp', 'stored' => 'passkey']),
            );
        $captured       = [];
        $moduleTemplate = $this->createModuleTemplateMock();
        $moduleTemplate
            ->method('assignMultiple')
            ->willReturnCallback(
                static function (array $vars) use (&$captured, $moduleTemplate): ModuleTemplate {
                    $captured = $vars;

                    return $moduleTemplate;
                },
            );
        $moduleTemplate
            ->method('renderResponse')
            ->willReturn(new HtmlResponse('<result-page>'));
        $this->moduleTemplateFactory
            ->method('create')
            ->willReturn($moduleTemplate);

        $this->subject->mfaFixResultAction($this->createStub(ServerRequestInterface::class));

        self::assertIsArray($captured['rows'] ?? null);
        self::assertIsArray($captured['rows'][0] ?? null);
        self::assertSame('Written, not in effect', $captured['rows'][0]['status'] ?? null);
        self::assertSame('badge-warning', $captured['rows'][0]['badgeClass'] ?? null);
    }

    #[Test]
    public function theResultPageRedirectsToTheMfaPageWhenNothingWasKept(): void
    {
        $backendUser = $this->createMock(BackendUserAuthentication::class);
        $backendUser
            ->method('getSessionData')
            ->willReturn(null);
        $backendUser
            ->expects(self::once())
            ->method('setAndSaveSessionData')
            ->with(
                'nr_passkeys_be_mfa_fix_result',
                null,
            );
        $GLOBALS['BE_USER'] = $backendUser;
        $this->moduleTemplateFactory
            ->expects(self::never())
            ->method('create');

        $response = $this->subject->mfaFixResultAction($this->createStub(ServerRequestInterface::class));

        self::assertSame(303, $response->getStatusCode());
        self::assertSame('/typo3/record/edit?mocked=1', $response->getHeaderLine('Location'));
    }

    /**
     * @param array{runtime?: string, stored?: string} $values
     */
    private static function diagnosisWithRecommendedProvider(string $effective, array $values): MfaDiagnosis
    {
        return new MfaDiagnosis(
            new MfaSystemPolicy(
                requireMfa: MfaSetting::fromValues('BE/requireMfa', '0', '0'),
                recommendedMfaProvider: MfaSetting::fromValues('BE/recommendedMfaProvider', $effective, 'totp', $values),
                extensionSettings: [],
                skipMfaOnPasskeyAuth: true,
                providers: [],
            ),
            [],
            [],
            0,
        );
    }

    /**
     * A controller whose MFA fix collaborators are real except the applier, the
     * diagnosis (one group "Editors", the passkey registered) and the form token.
     * The preview variables land in $captured by reference.
     *
     * @param array<string, mixed> $captured
     */
    private function mfaFixSubject(
        array &$captured,
        MfaFixApplier $applier,
        bool $withBackendUser = true,
        ?BackendUserAuthentication $backendUserMock = null,
    ): AdminModuleController {
        $backendUser = $backendUserMock ?? $this->createStub(BackendUserAuthentication::class);

        if (!$backendUserMock instanceof BackendUserAuthentication) {
            $backendUser
                ->method('isAdmin')
                ->willReturn(true);
            $backendUser
                ->method('isSystemMaintainer')
                ->willReturn(true);
        }

        if ($withBackendUser) {
            $GLOBALS['BE_USER'] = $backendUser;
        }

        $formProtection = $this->createStub(AbstractFormProtection::class);
        $formProtection
            ->method('generateToken')
            ->willReturn('test-form-token');
        $formProtection
            ->method('validateToken')
            ->willReturn(true);
        $formProtectionFactory = $this->createStub(FormProtectionFactory::class);
        $formProtectionFactory
            ->method('createFromRequest')
            ->willReturn($formProtection);
        $this->mfaDiagnosisService
            ->method('diagnose')
            ->willReturn(
                new MfaDiagnosis(
                    new MfaSystemPolicy(
                        requireMfa: MfaSetting::fromValues('BE/requireMfa', '0', '0', ['runtime' => '0']),
                        recommendedMfaProvider: MfaSetting::fromValues('BE/recommendedMfaProvider', 'totp', 'totp', ['stored' => 'totp']),
                        extensionSettings: [],
                        skipMfaOnPasskeyAuth: true,
                        providers: ['passkey' => new MfaProviderInfo('passkey', 'Passkey', true)],
                    ),
                    [new MfaGroupSettings(10, 'Editors', false, 'totp', new MfaTsConfig(), 'off', 14)],
                    [],
                    0,
                ),
            );
        $moduleTemplate = $this->createModuleTemplateMock();
        $moduleTemplate
            ->method('assignMultiple')
            ->willReturnCallback(
                static function (array $vars) use (&$captured, $moduleTemplate): ModuleTemplate {
                    $captured = $vars;

                    return $moduleTemplate;
                },
            );
        $moduleTemplate
            ->method('renderResponse')
            ->with('AdminModule/MfaFix')
            ->willReturn(new HtmlResponse('<mfa-fix>'));
        $this->moduleTemplateFactory
            ->method('create')
            ->willReturn($moduleTemplate);
        $uriBuilder = $this->createStub(UriBuilder::class);
        $uriBuilder
            ->method('buildUriFromRoute')
            ->willReturnCallback(
                static fn (string $route): string => '/route/' . $route,
            );

        return new AdminModuleController(
            $this->moduleTemplateFactory,
            $this->adoptionStatsService,
            $this->configService,
            $this->iconFactory,
            $this->pageRenderer,
            $uriBuilder,
            $this->mfaDiagnosisService,
            new MfaDiagnosisViewBuilder($uriBuilder),
            new MfaFixPlanner(),
            $applier,
            new MfaFixViewBuilder($uriBuilder),
            $formProtectionFactory,
        );
    }

    #[Test]
    public function docHeaderMenuCarriesALabelAsTheSelectsAccessibleName(): void
    {
        $moduleTemplate = $this->createModuleTemplateMock();
        $moduleTemplate
            ->method('renderResponse')
            ->willReturn(new HtmlResponse('<html></html>'));
        $this->moduleTemplateFactory
            ->method('create')
            ->willReturn($moduleTemplate);
        $this->subject->helpAction($this->createMock(ServerRequestInterface::class));

        self::assertCount(1, $this->addedMenus);
        self::assertSame('Passkey Management', $this->addedMenus[0]->getLabel());
    }

    #[Test]
    public function dashboardActionIncludesAllEnforcementLevels(): void
    {
        $stats = new AdoptionStats(totalUsers: 0, usersWithPasskeys: 0, groups: [], usersWithoutPasskeys: []);
        $this->adoptionStatsService
            ->method('getStats')
            ->willReturn($stats);
        $capturedVariables = [];
        $moduleTemplate    = $this->createModuleTemplateMock();
        $moduleTemplate->method('setTitle');
        $moduleTemplate
            ->method('assignMultiple')
            ->willReturnCallback(
                static function (array $vars) use (&$capturedVariables, $moduleTemplate): ModuleTemplate {
                    $capturedVariables = $vars;

                    return $moduleTemplate;
                },
            );
        $moduleTemplate
            ->method('renderResponse')
            ->willReturn(new HtmlResponse('<html></html>'));
        $this->moduleTemplateFactory
            ->method('create')
            ->willReturn($moduleTemplate);
        $request = $this->createMock(ServerRequestInterface::class);
        $this->subject->dashboardAction($request);
        self::assertArrayHasKey('enforcementLevels', $capturedVariables);
        $levels = $capturedVariables['enforcementLevels'];
        self::assertSame(
            ['off' => 'Off', 'encourage' => 'Encourage', 'required' => 'Required', 'enforced' => 'Enforced'],
            $levels,
        );
    }

    #[Test]
    public function dashboardActionUsesTranslatedEnforcementLevels(): void
    {
        $languageService = $this->createMock(LanguageService::class);
        $languageService
            ->method('sL')
            ->willReturnCallback(
                static function (string $key): string {
                    $map = [
                        'LLL:EXT:nr_passkeys_be/Resources/Private/Language/locallang.xlf:enforcement.level.off'       => 'Aus',
                        'LLL:EXT:nr_passkeys_be/Resources/Private/Language/locallang.xlf:enforcement.level.encourage' => 'Empfehlen',
                        'LLL:EXT:nr_passkeys_be/Resources/Private/Language/locallang.xlf:enforcement.level.required'  => 'Erforderlich',
                        'LLL:EXT:nr_passkeys_be/Resources/Private/Language/locallang.xlf:enforcement.level.enforced'  => 'Erzwungen',
                    ];

                    return $map[$key] ?? '';
                },
            );
        $GLOBALS['LANG'] = $languageService;
        $stats           = new AdoptionStats(totalUsers: 0, usersWithPasskeys: 0, groups: [], usersWithoutPasskeys: []);
        $this->adoptionStatsService
            ->method('getStats')
            ->willReturn($stats);
        $capturedVariables = [];
        $moduleTemplate    = $this->createModuleTemplateMock();
        $moduleTemplate->method('setTitle');
        $moduleTemplate
            ->method('assignMultiple')
            ->willReturnCallback(
                static function (array $vars) use (&$capturedVariables, $moduleTemplate): ModuleTemplate {
                    $capturedVariables = $vars;

                    return $moduleTemplate;
                },
            );
        $moduleTemplate
            ->method('renderResponse')
            ->willReturn(new HtmlResponse('<html></html>'));
        $this->moduleTemplateFactory
            ->method('create')
            ->willReturn($moduleTemplate);
        $request = $this->createMock(ServerRequestInterface::class);
        $this->subject->dashboardAction($request);
        self::assertArrayHasKey('enforcementLevels', $capturedVariables);
        $levels = $capturedVariables['enforcementLevels'];
        self::assertSame(
            ['off' => 'Aus', 'encourage' => 'Empfehlen', 'required' => 'Erforderlich', 'enforced' => 'Erzwungen'],
            $levels,
        );
    }

    /**
     * @return array<string, array{int, int, string}>
     */
    public static function adoptionBadgeTierProvider(): array
    {
        return [
            'no users'              => [0, 0, 'No users'],
            'getting started (0%)'  => [10, 0, 'Getting started'],
            'getting started (20%)' => [10, 2, 'Getting started'],
            'bronze (25%)'          => [4, 1, 'Bronze'],
            'bronze (49%)'          => [100, 49, 'Bronze'],
            'silver (50%)'          => [10, 5, 'Silver'],
            'silver (74%)'          => [100, 74, 'Silver'],
            'gold (75%)'            => [4, 3, 'Gold'],
            'gold (99%)'            => [100, 99, 'Gold'],
            'platinum (100%)'       => [5, 5, 'Platinum'],
        ];
    }

    #[Test]
    #[DataProvider('adoptionBadgeTierProvider')]
    public function dashboardActionAssignsCorrectAdoptionBadge(
        int $totalUsers,
        int $withPasskeys,
        string $expectedLabel,
    ): void {
        $stats = new AdoptionStats(
            totalUsers: $totalUsers,
            usersWithPasskeys: $withPasskeys,
            groups: [],
            usersWithoutPasskeys: [],
        );
        $this->adoptionStatsService
            ->method('getStats')
            ->willReturn($stats);
        $capturedVariables = [];
        $moduleTemplate    = $this->createModuleTemplateMock();
        $moduleTemplate->method('setTitle');
        $moduleTemplate
            ->method('assignMultiple')
            ->willReturnCallback(
                static function (array $vars) use (&$capturedVariables, $moduleTemplate): ModuleTemplate {
                    $capturedVariables = $vars;

                    return $moduleTemplate;
                },
            );
        $moduleTemplate
            ->method('renderResponse')
            ->willReturn(new HtmlResponse('<html></html>'));
        $this->moduleTemplateFactory
            ->method('create')
            ->willReturn($moduleTemplate);
        $request = $this->createMock(ServerRequestInterface::class);
        $this->subject->dashboardAction($request);
        self::assertArrayHasKey('adoptionBadge', $capturedVariables);
        $badge = $capturedVariables['adoptionBadge'];
        self::assertIsArray($badge);
        self::assertSame($expectedLabel, $badge['label']);
        self::assertArrayHasKey('class', $badge);
        self::assertArrayHasKey('icon', $badge);
    }
}
