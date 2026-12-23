<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\UserSettings;

use Netresearch\NrPasskeysBe\Service\CredentialRepository;
use Netresearch\NrPasskeysBe\Utility\PasskeyPanelInterface;
use Netresearch\NrPasskeysBe\Utility\TranslationTrait;
use TYPO3\CMS\Backend\Routing\UriBuilder;
use TYPO3\CMS\Core\Authentication\BackendUserAuthentication;
use TYPO3\CMS\Core\Authentication\Mfa\MfaProviderManifestInterface;
use TYPO3\CMS\Core\Authentication\Mfa\MfaProviderRegistry;
use TYPO3\CMS\Core\Information\Typo3Version;
use TYPO3\CMS\Core\Localization\LanguageService;
use TYPO3\CMS\Core\Page\PageRenderer;
use TYPO3\CMS\Core\Utility\GeneralUtility;

use function htmlspecialchars;
use function is_array;
use function is_numeric;
use function is_string;
use function sprintf;
use function strlen;

/**
 * Renders the passkey management panel in User Settings (Setup module) and on
 * the edit page of the MFA provider "Passkey".
 *
 * In User Settings it is registered via $GLOBALS['TYPO3_USER_SETTINGS']['columns']['passkeys']
 * as a 'type' => 'user' field with userFunc callback.
 *
 * Note: Dependencies are resolved via GeneralUtility::makeInstance() because
 * TYPO3's callUserFunction() does not use the DI container for instantiation.
 */
final class PasskeySettingsPanel implements PasskeyPanelInterface
{
    use TranslationTrait;

    /**
     * Render the passkey management panel.
     *
     * Called by TYPO3's GeneralUtility::callUserFunction() from the Setup module.
     *
     * @param array<string, mixed> $params Parameters from the user settings form
     *
     * @return string HTML output
     */
    public function render(array $params): string
    {
        return $this->renderPanel(false);
    }

    public function renderForMfaPage(): string
    {
        return $this->renderPanel(true);
    }

    private function renderPanel(bool $onMfaPage): string
    {
        $backendUser = $GLOBALS['BE_USER'] ?? null;

        if (!$backendUser instanceof BackendUserAuthentication) {
            return '';
        }

        $rawUid = $backendUser->user['uid'] ?? null;
        $userId = is_numeric($rawUid) ? (int) $rawUid : 0;

        if ($userId === 0) {
            return '';
        }

        $typo3Conf     = $GLOBALS['TYPO3_CONF_VARS'] ?? null;
        $sysConf       = is_array($typo3Conf) ? $typo3Conf['SYS'] ?? null : null;
        $encryptionKey = is_array($sysConf) && is_string($sysConf['encryptionKey'] ?? null) ? $sysConf['encryptionKey'] : '';

        if (strlen($encryptionKey) < 32) {
            $warning = $this->translate(
                'manage.warning.encryptionKey',
                'Passkey management is unavailable. The TYPO3 encryption key is missing or too short (minimum 32 characters). Configure it in Admin Tools > Settings > Configure Installation-Wide Options.',
            );

            return self::callout('danger', htmlspecialchars($warning, ENT_QUOTES, 'UTF-8'));
        }

        $pageRenderer = GeneralUtility::makeInstance(PageRenderer::class);
        $pageRenderer->loadJavaScriptModule('@netresearch/nr-passkeys-be/PasskeyManagement.js');
        $pageRenderer->addInlineLanguageLabelFile('EXT:nr_passkeys_be/Resources/Private/Language/locallang.xlf', 'js.');

        $credentialRepository = GeneralUtility::makeInstance(CredentialRepository::class);
        $passkeyCount         = $credentialRepository->countByBeUser($userId);
        $uriBuilder           = GeneralUtility::makeInstance(UriBuilder::class);
        $urls                 = [
            'list'            => (string) $uriBuilder->buildUriFromRoute('ajax_passkeys_manage_list'),
            'registerOptions' => (string) $uriBuilder->buildUriFromRoute('ajax_passkeys_manage_registration_options'),
            'registerVerify'  => (string) $uriBuilder->buildUriFromRoute('ajax_passkeys_manage_registration_verify'),
            'rename'          => (string) $uriBuilder->buildUriFromRoute('ajax_passkeys_manage_rename'),
            'remove'          => (string) $uriBuilder->buildUriFromRoute('ajax_passkeys_manage_remove'),
            'emailCode'       => (string) $uriBuilder->buildUriFromRoute('ajax_passkeys_manage_email_code'),
        ];

        return $this->buildHtml(
            $passkeyCount,
            $urls,
            $onMfaPage,
            self::isReadOnlyFor($backendUser),
            $this->defaultSecondFactorText(GeneralUtility::makeInstance(MfaProviderRegistry::class), $backendUser),
        );
    }

    /**
     * Whether the passkey list is shown without its controls: every passkey
     * write is refused while an administrator is switched to the user.
     */
    public static function isReadOnlyFor(BackendUserAuthentication $backendUser): bool
    {
        return $backendUser->getOriginalUserIdWhenInSwitchUserMode() !== null;
    }

    /**
     * Names the MFA provider the core asks for first after a password login, and
     * whether the user chose it as default; empty without an active provider.
     */
    public function defaultSecondFactorText(
        MfaProviderRegistry $registry,
        BackendUserAuthentication $backendUser,
    ): string {
        $provider = $registry->getFirstAuthenticationAwareProvider($backendUser);

        if (!$provider instanceof MfaProviderManifestInterface) {
            return '';
        }

        $title           = $provider->getTitle();
        $languageService = $GLOBALS['LANG'] ?? null;
        $translated      = $languageService instanceof LanguageService ? $languageService->sL($title) : '';
        $mfaSettings     = $backendUser->uc['mfa'] ?? null;
        $isChosen        = is_array($mfaSettings) && ($mfaSettings['defaultProvider'] ?? '') === $provider->getIdentifier();
        $text            = $isChosen ? $this->translate('manage.defaultSecondFactor.set', '%s. TYPO3 asks for it first after a password login.') : $this->translate(
            'manage.defaultSecondFactor.unset',
            'none chosen. TYPO3 asks for %s first after a password login.',
        );

        return sprintf($text, $translated !== '' ? $translated : $title);
    }

    /**
     * No control of the panel has a name attribute and every button is
     * type="button": both pages put the panel inside a core form.
     *
     * @param array<string, string> $urls                Token-protected backend route URLs
     * @param bool                  $onMfaPage           Whether the panel is on the edit page of the MFA provider
     * @param bool                  $readOnly            Whether to list the passkeys without controls
     * @param string                $defaultSecondFactor Text of defaultSecondFactorText()
     */
    public function buildHtml(
        int $passkeyCount,
        array $urls,
        bool $onMfaPage = false,
        bool $readOnly = false,
        string $defaultSecondFactor = '',
    ): string {
        $defaultLabel = $this->translate('manage.defaultSecondFactor', 'Default second factor:');
        $infoText     = $this->translate(
            'manage.info.passkeys',
            'Passkeys replace your password with biometric or device-based authentication (fingerprint, face, security key). We recommend registering at least two passkeys for backup — for example, your laptop and your phone.',
        );
        $title       = $this->translate('manage.title', 'Passkeys');
        $description = $onMfaPage ? $this->translate(
            'mfa.edit.description',
            'Every passkey in this list signs you in without a password. A passkey that confirms you with a PIN, fingerprint or face is also your second factor after a password login. User Settings > Passkeys shows the same list.',
        ) : $this->translate('manage.description', 'Manage your registered passkeys for passwordless login.');
        $addLabel         = $this->translate('manage.add', 'Add Passkey');
        $nameLabel        = $this->translate('manage.label.name', 'Name');
        $createdLabel     = $this->translate('manage.label.created', 'Created');
        $lastUsedLabel    = $this->translate('manage.label.lastUsed', 'Last Used');
        $actionsLabel     = $this->translate('manage.label.actions', 'Actions');
        $singleKeyWarning = $this->translate(
            'manage.warning.singleKey',
            'You only have one passkey registered. Consider adding a backup passkey.',
        );
        $noPasskeys = $onMfaPage && !$readOnly ? $this->translate(
            'mfa.edit.noPasskeys',
            'No passkeys registered. While this provider is active, a password login can ask for a passkey. Add a passkey or deactivate this provider.',
        ) : $this->translate('manage.noPasskeys', 'No passkeys registered.');
        $saveNotice = $this->translate(
            'mfa.edit.saveNotice',
            'Adding, renaming or removing a passkey takes effect immediately. "Save" only stores the default provider setting of this page.',
        );
        $newNameLabel   = $this->translate('manage.register.label', 'Name of the new passkey');
        $readOnlyNotice = $this->translate(
            'manage.switchUser',
            'You switched to this user. You can see the passkeys of this user, but you cannot add, rename or remove them.',
        );
        $nameHelp = $this->translate(
            'manage.label.name.help',
            'A descriptive label to identify this passkey (e.g. "MacBook TouchID", "YubiKey").',
        );
        $countBadgeClass = match (true) {
            $passkeyCount === 0 => 'badge-warning',
            $passkeyCount === 1 => 'badge-info',
            default             => 'badge-success',
        };
        $listUrl            = htmlspecialchars($urls['list'], ENT_QUOTES, 'UTF-8');
        $registerOptionsUrl = htmlspecialchars($urls['registerOptions'], ENT_QUOTES, 'UTF-8');
        $registerVerifyUrl  = htmlspecialchars($urls['registerVerify'], ENT_QUOTES, 'UTF-8');
        $renameUrl          = htmlspecialchars($urls['rename'], ENT_QUOTES, 'UTF-8');
        $removeUrl          = htmlspecialchars($urls['remove'], ENT_QUOTES, 'UTF-8');
        $emailCodeUrl       = htmlspecialchars($urls['emailCode'] ?? '', ENT_QUOTES, 'UTF-8');
        $title              = htmlspecialchars($title, ENT_QUOTES, 'UTF-8');
        $description        = htmlspecialchars($description, ENT_QUOTES, 'UTF-8');
        $addLabel           = htmlspecialchars($addLabel, ENT_QUOTES, 'UTF-8');
        $nameLabel          = htmlspecialchars($nameLabel, ENT_QUOTES, 'UTF-8');
        $createdLabel       = htmlspecialchars($createdLabel, ENT_QUOTES, 'UTF-8');
        $lastUsedLabel      = htmlspecialchars($lastUsedLabel, ENT_QUOTES, 'UTF-8');
        $actionsLabel       = htmlspecialchars($actionsLabel, ENT_QUOTES, 'UTF-8');
        $singleKeyWarning   = htmlspecialchars($singleKeyWarning, ENT_QUOTES, 'UTF-8');
        $noPasskeys         = htmlspecialchars($noPasskeys, ENT_QUOTES, 'UTF-8');
        $nameHelp           = htmlspecialchars($nameHelp, ENT_QUOTES, 'UTF-8');
        $newNameLabel       = htmlspecialchars($newNameLabel, ENT_QUOTES, 'UTF-8');
        $readOnlyNotice     = htmlspecialchars($readOnlyNotice, ENT_QUOTES, 'UTF-8');
        $infoText           = htmlspecialchars($infoText, ENT_QUOTES, 'UTF-8');
        $saveNotice         = htmlspecialchars($saveNotice, ENT_QUOTES, 'UTF-8');
        $heading            = $onMfaPage ? 'h2' : self::headingTag();

        // The MFA page explains the passkey above the panel.
        $intro = $onMfaPage ? '' : self::callout('info', $infoText);

        // The MFA page has the setting itself; the user settings of the core do not name the default.
        $defaultHint = $onMfaPage || $defaultSecondFactor === '' ? '' : '<p id="passkey-default-second-factor"><strong>' . htmlspecialchars($defaultLabel, ENT_QUOTES, 'UTF-8') . '</strong> ' . htmlspecialchars($defaultSecondFactor, ENT_QUOTES, 'UTF-8') . '</p>';

        // The core puts its save buttons on the MFA page. They do not touch the passkeys.
        $saveHint      = $onMfaPage && !$readOnly ? '<p id="passkey-save-notice">' . $saveNotice . '</p>' : '';
        $readOnlyFlag  = $readOnly ? 'true' : 'false';
        $actionsHeader = $readOnly ? '' : '<th scope="col">' . $actionsLabel . '</th>';
        $controls      = $readOnly ? self::callout('warning', $readOnlyNotice) : <<<HTML
            <div id="passkey-single-warning" class="callout callout-warning d-none" role="status" aria-live="polite"><div class="callout-content"><div class="callout-body">{$singleKeyWarning}</div></div></div>
                <div class="mb-3">
                    <label class="form-label" for="passkey-name-input">{$newNameLabel}</label>
                    <div class="d-flex align-items-center gap-2">
                        <input type="text" id="passkey-name-input" class="form-control form-control-sm passkey-name-input" value="Passkey" maxlength="128" autocomplete="off" aria-describedby="passkey-name-help" />
                        <button type="button" id="passkey-add-btn" class="btn btn-primary btn-sm">{$addLabel}</button>
                    </div>
                    <small id="passkey-name-help" class="form-text text-muted">{$nameHelp}</small>
                </div>
            HTML;

        return <<<HTML
            <style>.passkey-name-input{max-width:200px}</style>
            {$defaultHint}
            {$intro}
            <div id="passkey-management-container"
                 data-list-url="{$listUrl}"
                 data-register-options-url="{$registerOptionsUrl}"
                 data-register-verify-url="{$registerVerifyUrl}"
                 data-rename-url="{$renameUrl}"
                 data-remove-url="{$removeUrl}"
                 data-email-code-url="{$emailCodeUrl}"
                 data-read-only="{$readOnlyFlag}">
                <{$heading}>{$title} <span class="badge {$countBadgeClass}" id="passkey-count">{$passkeyCount}</span></{$heading}>
                <p class="text-muted">{$description}</p>
                {$saveHint}
                {$controls}
                <div id="passkey-status" class="visually-hidden" role="status"></div>
                <div id="passkey-empty" class="callout callout-info d-none" role="status" aria-live="polite"><div class="callout-content"><div class="callout-body">{$noPasskeys}</div></div></div>
                <div class="table-fit">
                    <table class="table table-hover" id="passkey-list-table">
                        <thead>
                            <tr>
                                <th scope="col">{$nameLabel}</th>
                                <th scope="col">{$createdLabel}</th>
                                <th scope="col">{$lastUsedLabel}</th>
                                {$actionsHeader}
                            </tr>
                        </thead>
                        <tbody id="passkey-list-body"></tbody>
                    </table>
                </div>
            </div>
            HTML;
    }

    /**
     * Core callout markup (the same structure f:be.infobox renders), without the
     * Bootstrap .alert that has no place in a module body.
     *
     * @param string $state   callout state: info, warning, danger, success, notice
     * @param string $message already escaped HTML
     */
    public static function callout(string $state, string $message): string
    {
        return '<div class="callout callout-' . $state . '"><div class="callout-content"><div class="callout-body">' . $message . '</div></div></div>';
    }

    /**
     * The setup module puts an h2 above each tab's fields on TYPO3 14 only; on
     * 12 and 13 the fields follow the module's h1 directly. One level below
     * whatever precedes the panel keeps the outline without a skipped level.
     */
    public static function headingTag(): string
    {
        return self::headingTagFor((new Typo3Version())->getMajorVersion());
    }

    /**
     * @internal
     */
    public static function headingTagFor(int $majorVersion): string
    {
        return $majorVersion >= 14 ? 'h3' : 'h2';
    }
}
