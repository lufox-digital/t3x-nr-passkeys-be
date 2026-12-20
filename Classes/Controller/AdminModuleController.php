<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Controller;

use Netresearch\NrPasskeysBe\Domain\Dto\MfaDiagnosis;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaFixContext;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaFixPlan;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaFixRequest;
use Netresearch\NrPasskeysBe\Domain\Enum\EnforcementLevel;
use Netresearch\NrPasskeysBe\Service\AdoptionStatsService;
use Netresearch\NrPasskeysBe\Service\ExtensionConfigurationService;
use Netresearch\NrPasskeysBe\Service\MfaDiagnosisService;
use Netresearch\NrPasskeysBe\Service\MfaFixApplier;
use Netresearch\NrPasskeysBe\Service\MfaFixPlanner;
use Netresearch\NrPasskeysBe\Utility\TranslationTrait;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use RuntimeException;
use TYPO3\CMS\Backend\Routing\UriBuilder;
use TYPO3\CMS\Backend\Template\Components\ButtonBar;
use TYPO3\CMS\Backend\Template\Components\Buttons\LinkButton;
use TYPO3\CMS\Backend\Template\Components\ComponentFactory;
use TYPO3\CMS\Backend\Template\Components\Menu\Menu;
use TYPO3\CMS\Backend\Template\Components\Menu\MenuItem;
use TYPO3\CMS\Backend\Template\Components\MenuRegistry;
use TYPO3\CMS\Backend\Template\ModuleTemplate;
use TYPO3\CMS\Backend\Template\ModuleTemplateFactory;
use TYPO3\CMS\Core\Authentication\BackendUserAuthentication;
use TYPO3\CMS\Core\FormProtection\FormProtectionFactory;
use TYPO3\CMS\Core\Http\RedirectResponse;
use TYPO3\CMS\Core\Imaging\IconFactory;
use TYPO3\CMS\Core\Imaging\IconSize;
use TYPO3\CMS\Core\Page\PageRenderer;
use TYPO3\CMS\Core\Utility\GeneralUtility;

use function class_exists;
use function enum_exists;
use function is_array;
use function is_string;

/**
 * Backend module controller for the passkey management admin module.
 *
 * Provides the dashboard, MFA diagnosis and help views under Admin Tools > Passkey Management.
 */
final class AdminModuleController
{
    use TranslationTrait;

    /**
     * English fallback for the module.title label.
     */
    private const MODULE_TITLE_FALLBACK = 'Passkey Management';

    /** Form name and action of the CSRF token of the MFA fix confirmation. */
    private const MFA_FIX_FORM_NAME = 'nrPasskeysMfaFix';

    private const MFA_FIX_FORM_ACTION = 'apply';

    /** Backend user session key that holds the result of the MFA fix until the result page shows it. */
    private const MFA_FIX_RESULT_SESSION_KEY = 'nr_passkeys_be_mfa_fix_result';

    /**
     * Resolved docheader ComponentFactory (TYPO3 v14+), or null on v12/v13 where it
     * does not exist. false means "not yet resolved" (lazy, resolved at most once).
     */
    private ComponentFactory|false|null $componentFactory = false;

    public function __construct(
        private readonly ModuleTemplateFactory $moduleTemplateFactory,
        private readonly AdoptionStatsService $adoptionStatsService,
        private readonly ExtensionConfigurationService $configService,
        private readonly IconFactory $iconFactory,
        private readonly PageRenderer $pageRenderer,
        private readonly UriBuilder $uriBuilder,
        private readonly MfaDiagnosisService $mfaDiagnosisService,
        private readonly MfaDiagnosisViewBuilder $mfaDiagnosisViewBuilder,
        private readonly MfaFixPlanner $mfaFixPlanner,
        private readonly MfaFixApplier $mfaFixApplier,
        private readonly MfaFixViewBuilder $mfaFixViewBuilder,
        private readonly FormProtectionFactory $formProtectionFactory,
    ) {}

    /**
     * Render the passkey adoption dashboard.
     */
    public function dashboardAction(ServerRequestInterface $request): ResponseInterface
    {
        $moduleTemplate = $this->moduleTemplateFactory->create($request);
        $moduleTemplate->setTitle($this->translate('module.title', self::MODULE_TITLE_FALLBACK));
        $this->buildDocHeaderMenu($moduleTemplate, 'dashboard');
        $this->addHelpButton($moduleTemplate);
        $stats     = $this->adoptionStatsService->getStats();
        $groupData = [];

        foreach ($stats->groups as $group) {
            $groupData[] = [
                'uid'                => $group->uid,
                'title'              => $group->title,
                'enforcement'        => $group->enforcement,
                'gracePeriodDays'    => $group->gracePeriodDays,
                'totalUsers'         => $group->totalUsers,
                'usersWithPasskeys'  => $group->usersWithPasskeys,
                'adoptionPercentage' => $group->adoptionPercentage(),
            ];
        }

        $userData = [];

        foreach ($stats->usersWithoutPasskeys as $user) {
            $editUrl    = (string) $this->uriBuilder->buildUriFromRoute('record_edit', ['edit[be_users][' . $user->uid . ']' => 'edit']);
            $userData[] = [
                'uid'                      => $user->uid,
                'username'                 => $user->username,
                'realName'                 => $user->realName,
                'groups'                   => $user->groups,
                'gracePeriodStart'         => $user->gracePeriodStart,
                'gracePeriodRemainingDays' => $user->gracePeriodRemainingDays,
                'nudgeUntil'               => $user->nudgeUntil,
                'hasActiveNudge'           => $user->hasActiveNudge(),
                'editUrl'                  => $editUrl,
            ];
        }

        $config             = $this->configService->getConfiguration();
        $adoptionPercentage = $stats->adoptionPercentage();
        $moduleTemplate->assignMultiple(
            [
                'totalUsers'                    => $stats->totalUsers,
                'usersWithPasskeys'             => $stats->usersWithPasskeys,
                'adoptionPercentage'            => $adoptionPercentage,
                'adoptionBadge'                 => $this->adoptionBadge($adoptionPercentage, $stats->totalUsers),
                'groups'                        => $groupData,
                'usersWithoutPasskeys'          => $userData,
                'usersWithoutPasskeysTruncated' => $stats->usersWithoutPasskeysTruncated,
                'usersWithoutPasskeysLimit'     => AdoptionStatsService::USERS_WITHOUT_PASSKEYS_LIMIT,
                'enforcementLevels'             => $this->getEnforcementLevelOptions(),
                'helpUrl'                       => (string) $this->uriBuilder->buildUriFromRoute('admin_passkeys.help'),
                'configRpId'                    => $this->configService->getEffectiveRpId(),
                'configRpIdIsAutoDetected'      => $config->getRpId() === '',
                'configOriginIsAutoDetected'    => $config->getOrigin() === '',
                'invalidRelatedOrigins'         => $config->getInvalidRelatedOrigins(),
                'isNewInstallation'             => $stats->usersWithPasskeys === 0,
            ],
        );
        $this->pageRenderer->loadJavaScriptModule('@netresearch/nr-passkeys-be/PasskeyDashboard.js');
        $this->pageRenderer->addCssFile('EXT:nr_passkeys_be/Resources/Public/Css/backend.css');
        $this->pageRenderer->addInlineLanguageLabelFile(
            'EXT:nr_passkeys_be/Resources/Private/Language/locallang.xlf',
            'js.',
        );

        return $moduleTemplate->renderResponse('AdminModule/Dashboard');
    }

    /**
     * Render the MFA diagnosis: MFA settings, where each is set, and the
     * conflicts between them and the passkey enforcement. Reads only.
     */
    public function mfaAction(ServerRequestInterface $request): ResponseInterface
    {
        $moduleTemplate = $this->moduleTemplateFactory->create($request);
        $moduleTemplate->setTitle(
            $this->translate('module.title', self::MODULE_TITLE_FALLBACK) . ' – ' . $this->translate('module.mfa', 'MFA'),
        );
        $this->buildDocHeaderMenu($moduleTemplate, 'mfa');
        $this->addHelpButton($moduleTemplate);
        $moduleTemplate->assignMultiple($this->mfaDiagnosisViewBuilder->build($this->mfaDiagnosisService->diagnose()));

        return $moduleTemplate->renderResponse('AdminModule/Mfa');
    }

    /**
     * Preview of the MFA fix: the changes the chosen goal would make, with the
     * value now and after the fix, and a form to choose the goal. Reads only.
     * Opened by the Fix link of a conflict (GET) or by the goal form (POST).
     */
    public function mfaFixAction(ServerRequestInterface $request): ResponseInterface
    {
        $parameters = $request->getMethod() === 'POST' ? $request->getParsedBody() : $request->getQueryParams();
        $diagnosis  = $this->mfaDiagnosisService->diagnose();
        $plan       = $this->mfaFixPlanner->plan(
            $diagnosis,
            MfaFixRequest::fromParameters(is_array($parameters) ? $parameters : []),
            $this->mfaFixContext(),
        );

        return $this->renderMfaFix($request, $diagnosis, $plan, '');
    }

    /**
     * Apply the previewed MFA fix. POST only, with the CSRF token of the
     * preview and in sudo mode (route option in Modules.php). The plan is
     * computed again from the current state; if it differs from the preview,
     * nothing is written and the new preview is shown.
     */
    public function mfaFixApplyAction(ServerRequestInterface $request): ResponseInterface
    {
        $body       = $request->getParsedBody();
        $body       = is_array($body) ? $body : [];
        $diagnosis  = $this->mfaDiagnosisService->diagnose();
        $plan       = $this->mfaFixPlanner->plan($diagnosis, MfaFixRequest::fromParameters($body), $this->mfaFixContext());
        $tokenValid = $this->formProtectionFactory
            ->createFromRequest($request)
            ->validateToken(
                self::stringParameter($body, 'formToken'),
                self::MFA_FIX_FORM_NAME,
                self::MFA_FIX_FORM_ACTION,
            );

        if (!$tokenValid) {
            return $this->renderMfaFix($request, $diagnosis, $plan, 'invalidToken');
        }

        $backendUser = $this->backendUser();
        $result      = $this->mfaFixApplier->apply($plan, self::stringParameter($body, 'fingerprint'), $backendUser);

        if ($result->stale) {
            return $this->renderMfaFix($request, $diagnosis, $result->plan, 'stale');
        }

        $backendUser->setAndSaveSessionData(
            self::MFA_FIX_RESULT_SESSION_KEY,
            $this->mfaFixViewBuilder->resultRows($result),
        );

        return new RedirectResponse((string) $this->uriBuilder->buildUriFromRoute('admin_passkeys.mfaFixResult'), 303);
    }

    /**
     * Show what the last confirmation wrote and what it did not, once.
     */
    public function mfaFixResultAction(ServerRequestInterface $request): ResponseInterface
    {
        $backendUser = $this->backendUser();
        $rows        = $backendUser->getSessionData(self::MFA_FIX_RESULT_SESSION_KEY);
        $backendUser->setAndSaveSessionData(self::MFA_FIX_RESULT_SESSION_KEY, null);

        if (!is_array($rows)) {
            return new RedirectResponse((string) $this->uriBuilder->buildUriFromRoute('admin_passkeys.mfa'), 303);
        }

        $moduleTemplate = $this->moduleTemplateFactory->create($request);
        $moduleTemplate->setTitle(
            $this->translate('module.title', self::MODULE_TITLE_FALLBACK) . ' – ' . $this->translate('mfaFix.result.title', 'MFA changes applied'),
        );
        $this->buildDocHeaderMenu($moduleTemplate, 'mfa');
        $this->addHelpButton($moduleTemplate);

        // This request loaded the configuration files again, so the diagnosis shows the values now in effect.
        $rows = $this->mfaFixViewBuilder->withEffectiveValues($rows, $this->mfaDiagnosisService->diagnose());
        $moduleTemplate->assignMultiple(
            ['rows' => $rows, 'mfaUrl' => (string) $this->uriBuilder->buildUriFromRoute('admin_passkeys.mfa')],
        );

        return $moduleTemplate->renderResponse('AdminModule/MfaFixResult');
    }

    /**
     * @param string $notice "stale", "invalidToken" or empty
     */
    private function renderMfaFix(
        ServerRequestInterface $request,
        MfaDiagnosis $diagnosis,
        MfaFixPlan $plan,
        string $notice,
    ): ResponseInterface {
        $moduleTemplate = $this->moduleTemplateFactory->create($request);
        $moduleTemplate->setTitle(
            $this->translate('module.title', self::MODULE_TITLE_FALLBACK) . ' – ' . $this->translate('mfaFix.title', 'Fix MFA settings'),
        );
        $this->buildDocHeaderMenu($moduleTemplate, 'mfa');
        $this->addHelpButton($moduleTemplate);
        $formToken = $this->formProtectionFactory
            ->createFromRequest($request)
            ->generateToken(
                self::MFA_FIX_FORM_NAME,
                self::MFA_FIX_FORM_ACTION,
            );
        $moduleTemplate->assignMultiple(
            $this->mfaFixViewBuilder->preview($diagnosis, $plan, $formToken, $notice === 'stale') + ['invalidToken' => $notice === 'invalidToken'],
        );

        // Sets the bounds of the grace period only while the level "Required" is selected.
        $this->pageRenderer->loadJavaScriptModule('@netresearch/nr-passkeys-be/MfaFix.js');

        return $moduleTemplate->renderResponse('AdminModule/MfaFix');
    }

    private function mfaFixContext(): MfaFixContext
    {
        $backendUser = $this->backendUser();

        return new MfaFixContext(
            isAdmin: $backendUser->isAdmin(),
            isSystemMaintainer: $backendUser->isSystemMaintainer(),
            settingsWritable: $this->mfaFixApplier->isSettingsWritable(),
        );
    }

    private function backendUser(): BackendUserAuthentication
    {
        $backendUser = $GLOBALS['BE_USER'] ?? null;

        if (!$backendUser instanceof BackendUserAuthentication) {
            throw new RuntimeException('The MFA fix needs a signed-in backend user.', 1766180001);
        }

        return $backendUser;
    }

    /**
     * @param array<array-key, mixed> $parameters
     */
    private static function stringParameter(array $parameters, string $name): string
    {
        $value = $parameters[$name] ?? '';

        return is_string($value) ? $value : '';
    }

    /**
     * Render the help/documentation view.
     */
    public function helpAction(ServerRequestInterface $request): ResponseInterface
    {
        $moduleTemplate = $this->moduleTemplateFactory->create($request);
        $moduleTemplate->setTitle(
            $this->translate('module.title', self::MODULE_TITLE_FALLBACK) . ' – ' . $this->translate('module.help', 'Help'),
        );
        $this->buildDocHeaderMenu($moduleTemplate, 'help');
        $this->addHelpButton($moduleTemplate);
        $moduleTemplate->assignMultiple(
            ['dashboardUrl' => (string) $this->uriBuilder->buildUriFromRoute('admin_passkeys')],
        );

        return $moduleTemplate->renderResponse('AdminModule/Help');
    }

    /**
     * Set up the docheader tab menu for Dashboard/MFA/Help navigation.
     */
    private function buildDocHeaderMenu(ModuleTemplate $moduleTemplate, string $activeTab): void
    {
        $menuRegistry = $moduleTemplate
            ->getDocHeaderComponent()
            ->getMenuRegistry();
        $menu = $this->createMenu($menuRegistry);
        $menu->setIdentifier('PasskeyManagementMenu');

        // TYPO3 12/13 render this menu as a <select>; the label is its accessible name.
        $menu->setLabel($this->translate('module.title', self::MODULE_TITLE_FALLBACK));

        $dashboardItem = $this
            ->createMenuItem($menu)
            ->setTitle($this->translate('module.dashboard', 'Dashboard'))
            ->setHref(
                (string) $this->uriBuilder->buildUriFromRoute('admin_passkeys'),
            );

        if ($activeTab === 'dashboard') {
            $dashboardItem->setActive(true);
        }

        $menu->addMenuItem($dashboardItem);
        $mfaItem = $this
            ->createMenuItem($menu)
            ->setTitle($this->translate('module.mfa', 'MFA'))
            ->setHref(
                (string) $this->uriBuilder->buildUriFromRoute('admin_passkeys.mfa'),
            );

        if ($activeTab === 'mfa') {
            $mfaItem->setActive(true);
        }

        $menu->addMenuItem($mfaItem);
        $helpItem = $this
            ->createMenuItem($menu)
            ->setTitle($this->translate('module.help', 'Help'))
            ->setHref(
                (string) $this->uriBuilder->buildUriFromRoute('admin_passkeys.help'),
            );

        if ($activeTab === 'help') {
            $helpItem->setActive(true);
        }

        $menu->addMenuItem($helpItem);
        $menuRegistry->addMenu($menu);
    }

    /**
     * Create a docheader Menu, using the v14+ ComponentFactory when available and
     * falling back to the (v12/v13-only, non-deprecated there) MenuRegistry::makeMenu().
     */
    private function createMenu(MenuRegistry $menuRegistry): Menu
    {
        $factory = $this->componentFactory();

        if ($factory instanceof ComponentFactory) {
            return $factory->createMenu();
        }

        return $menuRegistry->makeMenu();
    }

    /**
     * Create a docheader MenuItem, using the v14+ ComponentFactory when available and
     * falling back to the (v12/v13-only, non-deprecated there) Menu::makeMenuItem().
     */
    private function createMenuItem(Menu $menu): MenuItem
    {
        $factory = $this->componentFactory();

        if ($factory instanceof ComponentFactory) {
            return $factory->createMenuItem();
        }

        return $menu->makeMenuItem();
    }

    /**
     * Resolve the docheader ComponentFactory once. Returns null on TYPO3 v12/v13
     * where the class does not exist (callers fall back to the deprecated make* API).
     */
    private function componentFactory(): ?ComponentFactory
    {
        if ($this->componentFactory === false) {
            $this->componentFactory = class_exists(ComponentFactory::class) ? GeneralUtility::makeInstance(ComponentFactory::class) : null;
        }

        return $this->componentFactory;
    }

    /**
     * Build an associative array of enforcement-level values to display labels.
     *
     * Uses LanguageService for i18n when available, falls back to English.
     *
     * @return array<string, string>
     */
    private function getEnforcementLevelOptions(): array
    {
        $options = [];

        foreach (EnforcementLevel::cases() as $level) {
            $fallback = match ($level) {
                EnforcementLevel::Off       => 'Off',
                EnforcementLevel::Encourage => 'Encourage',
                EnforcementLevel::Required  => 'Required',
                EnforcementLevel::Enforced  => 'Enforced',
            };
            $options[$level->value] = $this->translate('enforcement.level.' . $level->value, $fallback);
        }

        return $options;
    }

    /**
     * Add a help icon button to the right side of the DocHeader button bar.
     */
    private function addHelpButton(ModuleTemplate $moduleTemplate): void
    {
        $buttonBar = $moduleTemplate
            ->getDocHeaderComponent()
            ->getButtonBar();
        $helpButton = $this
            ->createLinkButton($buttonBar)
            ->setHref(
                (string) $this->uriBuilder->buildUriFromRoute('admin_passkeys.help'),
            )
            ->setTitle($this->translate('module.help', 'Help'))
            ->setIcon(
                $this->iconFactory->getIcon(
                    'actions-question-circle',
                    ...enum_exists(IconSize::class) ? [IconSize::SMALL] : ['small'],
                ),
            )
            ->setShowLabelText(false);
        $buttonBar->addButton($helpButton, ButtonBar::BUTTON_POSITION_RIGHT, 1);
    }

    /**
     * Create a docheader LinkButton, using the v14+ ComponentFactory when available and
     * falling back to the (v12/v13-only, non-deprecated there) ButtonBar::makeLinkButton().
     */
    private function createLinkButton(ButtonBar $buttonBar): LinkButton
    {
        $factory = $this->componentFactory();

        if ($factory instanceof ComponentFactory) {
            return $factory->createLinkButton();
        }

        return $buttonBar->makeLinkButton();
    }

    /**
     * Determine the adoption badge tier based on percentage.
     *
     * @return array{label: string, class: string, icon: string}
     */
    private function adoptionBadge(float $percentage, int $totalUsers): array
    {
        if ($totalUsers === 0) {
            return [
                'label' => $this->translate('dashboard.badge.noUsers', 'No users'),
                'class' => 'badge-secondary',
                'icon'  => 'actions-minus',
            ];
        }

        return match (true) {
            $percentage >= 100.0 => [
                'label' => $this->translate('dashboard.badge.platinum', 'Platinum'),
                'class' => 'badge-success',
                'icon'  => 'actions-bolt',
            ],
            $percentage >= 75.0 => [
                'label' => $this->translate('dashboard.badge.gold', 'Gold'),
                'class' => 'badge-info',
                'icon'  => 'actions-star',
            ],
            $percentage >= 50.0 => [
                'label' => $this->translate('dashboard.badge.silver', 'Silver'),
                'class' => 'badge-secondary',
                'icon'  => 'actions-check',
            ],
            $percentage >= 25.0 => [
                'label' => $this->translate('dashboard.badge.bronze', 'Bronze'),
                'class' => 'badge-warning',
                'icon'  => 'actions-arrow-up',
            ],
            default => [
                'label' => $this->translate('dashboard.badge.gettingStarted', 'Getting started'),
                'class' => 'badge-danger',
                'icon'  => 'actions-rocket',
            ],
        };
    }
}
