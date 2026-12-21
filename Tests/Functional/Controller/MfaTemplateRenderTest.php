<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Tests\Functional\Controller;

use Netresearch\NrPasskeysBe\Controller\MfaDiagnosisViewBuilder;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaAffectedUser;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaConflictFinding;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaDiagnosis;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaGroupSettings;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaProviderInfo;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaSetting;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaSettingOrigin;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaSystemPolicy;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaTsConfig;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaUnreadableUser;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaUserFacts;
use Netresearch\NrPasskeysBe\Domain\Enum\EnforcementLevel;
use Netresearch\NrPasskeysBe\Domain\Enum\MfaConflict;
use Netresearch\NrPasskeysBe\Domain\Enum\MfaSettingSource;
use Netresearch\NrPasskeysBe\Service\MfaDiagnosisService;
use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\Attributes\Test;
use TYPO3\CMS\Core\Core\SystemEnvironmentBuilder;
use TYPO3\CMS\Core\Http\NormalizedParams;
use TYPO3\CMS\Core\Http\ServerRequest;
use TYPO3\CMS\Core\Localization\LanguageServiceFactory;
use TYPO3\CMS\Core\View\ViewFactoryData;
use TYPO3\CMS\Core\View\ViewFactoryInterface;
use TYPO3\CMS\Fluid\View\StandaloneView;
use TYPO3\TestingFramework\Core\Functional\FunctionalTestCase;

/**
 * Renders the MFA view template with every conflict, badge and box, so that a
 * Fluid error or an unknown argument shows up without a browser. The layout is
 * a fixture that renders only the section "Content".
 */
#[CoversNothing]
final class MfaTemplateRenderTest extends FunctionalTestCase
{
    protected array $coreExtensionsToLoad = ['setup'];

    protected array $testExtensionsToLoad = ['netresearch/nr-passkeys-be'];

    protected function setUp(): void
    {
        parent::setUp();
        $this->importCSVDataSet(__DIR__ . '/../../Fixtures/be_users.csv');
        $this->setUpBackendUser(1);
        $GLOBALS['LANG'] = $this
            ->get(LanguageServiceFactory::class)
            ->create('default');
    }

    #[Test]
    public function everyConflictBadgeAndOriginRenders(): void
    {
        $admin = self::user(
            isAdmin: true,
            active: ['passkey'],
            locked: ['passkey'],
            tsConfigIncludes: 'EXT:site/Configuration/admin.tsconfig',
        );
        $html = $this->render(
            new MfaDiagnosis(
                self::policy(overridden: true, withPasskey: true),
                [
                    new MfaGroupSettings(
                        3,
                        'Hidden editors',
                        true,
                        'totp',
                        new MfaTsConfig(['required' => '1']),
                        'required',
                        14,
                        tsConfigIncludes: 'EXT:site/Configuration/editors.tsconfig',
                    ),
                    new MfaGroupSettings(
                        4,
                        'Broken group',
                        false,
                        'totp',
                        new MfaTsConfig([], ['disableProviders']),
                        'bogus',
                        0,
                    ),
                ],
                [
                    new MfaConflictFinding(
                        MfaConflict::PasskeyNotAllowed,
                        [
                            new MfaSettingOrigin(MfaSettingSource::GroupRecord, 'mfa_providers', 3, 'Hidden editors'),
                            new MfaSettingOrigin(
                                MfaSettingSource::GroupTsConfig,
                                'auth.mfa.disableProviders',
                                4,
                                'Broken group',
                                true,
                            ),
                        ],
                        [new MfaAffectedUser($admin, ['totp'], '')],
                    ),
                    new MfaConflictFinding(
                        MfaConflict::RecommendedProviderNotPasskey,
                        [new MfaSettingOrigin(MfaSettingSource::GlobalTsConfig, 'auth.mfa.recommendedProvider')],
                        [new MfaAffectedUser($admin, ['totp', 'passkey'], 'totp')],
                    ),
                    new MfaConflictFinding(MfaConflict::LockedProvider, [], [new MfaAffectedUser($admin, ['totp'], '')]),
                    new MfaConflictFinding(
                        MfaConflict::PasskeyLoginNotCredited,
                        [],
                        [new MfaAffectedUser($admin, ['totp'], '')],
                    ),
                    new MfaConflictFinding(
                        MfaConflict::PasskeyLoginNeedsUserVerification,
                        [
                            new MfaSettingOrigin(
                                MfaSettingSource::ExtensionConfiguration,
                                MfaDiagnosisService::EXTENSION_SETTINGS_PATH . 'userVerification',
                            ),
                        ],
                        [new MfaAffectedUser($admin, ['totp'], '')],
                    ),
                    new MfaConflictFinding(
                        MfaConflict::RuntimeOverride,
                        [new MfaSettingOrigin(MfaSettingSource::Runtime, 'BE/requireMfa')],
                        [],
                    ),
                    new MfaConflictFinding(
                        MfaConflict::EmailConfirmationWithoutAddress,
                        [],
                        [new MfaAffectedUser($admin, ['totp'], '', true)],
                    ),
                    new MfaConflictFinding(
                        MfaConflict::ActiveProviderNotOffered,
                        [],
                        [new MfaAffectedUser($admin, ['totp'], '')],
                    ),
                ],
                4,
                [
                    $admin,
                    self::user(isAdmin: false, active: [], locked: [], enforcement: null),
                    self::user(
                        isAdmin: false,
                        active: [],
                        locked: [],
                        enforcement: null,
                        uid: 7,
                        username: 'no_groups',
                        groupUids: [],
                    ),
                ],
                [new MfaUnreadableUser(9, 'broken_mfa')],
            ),
        );

        foreach (MfaConflict::cases() as $conflict) {
            self::assertStringContainsString('data-conflict="' . $conflict->value . '"', $html);
        }

        self::assertStringContainsString('callout-danger', $html);
        self::assertStringContainsString('callout-warning', $html);
        self::assertStringContainsString('callout-info', $html);
        self::assertStringContainsString('The passkey is not allowed where MFA needs it', $html);
        self::assertStringContainsString('Users without an email address cannot confirm the MFA setup', $html);
        self::assertStringContainsString('Users whose MFA step asks for a provider that is not offered', $html);
        self::assertStringContainsString('Asked first, not offered: ', $html);
        self::assertStringContainsString('A passkey login counts as second factor only with user verification', $html);

        // A value set in a condition block is marked, in the origins of a conflict and in the table of groups.
        self::assertSame(
            1,
            substr_count(
                $html,
                '<span class="badge badge-info">inside a condition: the source only where the condition matches</span>',
            ),
        );
        self::assertSame(1, substr_count($html, '<span class="badge badge-info">set or changed in a condition</span>'));
        self::assertStringContainsString('this user cannot sign in.', $html);
        self::assertStringContainsString('id="passkey-mfa-unreadable-users"', $html);
        self::assertStringContainsString('edit%5Bbe_users%5D%5B9%5D=edit', $html);
        self::assertStringContainsString('id="passkey-mfa-unknown-enforcement"', $html);
        self::assertStringContainsString('<span class="badge badge-danger">invalid value</span>', $html);
        self::assertStringContainsString('edit%5Bbe_groups%5D%5B3%5D=edit', $html);
        self::assertStringContainsString('edit%5Bbe_users%5D%5B1%5D=edit', $html);

        // Links that stand inside a line of text are underlined, as TYPO3 v14 does in a callout and v13 does not:
        // the two origin record links and the user link followed by its groups. A link alone in its item stays plain,
        // as the link of a user without groups does.
        self::assertMatchesRegularExpression(
            '#<a class="text-decoration-underline" href="[^"]*edit%5Bbe_groups%5D%5B3%5D=edit#',
            $html,
        );
        self::assertSame(3, substr_count($html, '<a class="text-decoration-underline" '));
        self::assertMatchesRegularExpression('#<li><a href="[^"]*edit%5Bbe_users%5D%5B9%5D=edit#', $html);
        self::assertMatchesRegularExpression('#<li><a href="[^"]*edit%5Bbe_users%5D%5B7%5D=edit#', $html);
        self::assertStringContainsString(
            'Not set in the TSconfig field of a group or user record. Possible sources:',
            $html,
        );

        // The hidden group and the seven affected-user rows of the admin name their included files.
        self::assertSame(8, substr_count($html, 'class="text-muted passkey-mfa-tsconfig-includes"'));
        self::assertStringContainsString(
            'Included TSconfig files: <code>EXT:site/Configuration/editors.tsconfig</code>',
            $html,
        );
        self::assertStringContainsString(
            'Included TSconfig files: <code>EXT:site/Configuration/admin.tsconfig</code>',
            $html,
        );
        self::assertStringContainsString('<span class="badge badge-warning">Overridden at runtime</span>', $html);

        // One admin badge per affected-user row (seven conflicts list the admin) and one for the hidden group.
        self::assertSame(8, substr_count($html, '<span class="badge badge-default">'));
        self::assertStringContainsString('Evaluated: 4 active backend users.', $html);
        self::assertStringNotContainsString('The MFA provider &quot;passkey&quot; is ', $html);
        self::assertDoesNotMatchRegularExpression('/\{[a-zA-Z_.]+\}|<f:/', $html);
    }

    #[Test]
    public function withoutConflictsAndWithoutThePasskeyProviderTheBoxesRender(): void
    {
        $html = $this->render(new MfaDiagnosis(self::policy(overridden: false, withPasskey: false), [], [], 0));

        self::assertStringContainsString('The MFA provider &quot;passkey&quot; is ', $html);
        self::assertStringContainsString('callout-success', $html);
        self::assertStringNotContainsString('data-conflict=', $html);
        self::assertStringNotContainsString('badge-warning', $html);
        self::assertStringNotContainsString('passkey-mfa-unreadable-users', $html);
        self::assertStringNotContainsString('passkey-mfa-unknown-enforcement', $html);
        self::assertDoesNotMatchRegularExpression('/\{[a-zA-Z_.]+\}|<f:/', $html);
    }

    /**
     * TYPO3 v13 and v14 render through the ViewFactoryInterface, TYPO3 v12,
     * which does not have it, through the StandaloneView. Both get the same
     * template, partial and layout paths and the same variables.
     */
    private function render(MfaDiagnosis $diagnosis): string
    {
        $request = (new ServerRequest('https://example.com/typo3/'))->withAttribute(
            'applicationType',
            SystemEnvironmentBuilder::REQUESTTYPE_BE,
        );
        $request                  = $request->withAttribute('normalizedParams', NormalizedParams::createFromRequest($request));
        $GLOBALS['TYPO3_REQUEST'] = $request;
        $extensionPath            = __DIR__ . '/../../../Resources/Private/';
        $variables                = $this
            ->get(MfaDiagnosisViewBuilder::class)
            ->build($diagnosis);

        if (!interface_exists(ViewFactoryInterface::class)) {
            $view = new StandaloneView();
            $view->setRequest($request);
            $view->setTemplateRootPaths([$extensionPath . 'Templates/']);
            $view->setPartialRootPaths([$extensionPath . 'Partials/']);
            $view->setLayoutRootPaths([__DIR__ . '/Fixtures/Layouts/']);
            $view->setTemplate('AdminModule/Mfa');
            $view->assignMultiple($variables);

            return $view->render();
        }

        $view = $this
            ->get(ViewFactoryInterface::class)
            ->create(
                new ViewFactoryData(
                    templateRootPaths: [$extensionPath . 'Templates/'],
                    partialRootPaths: [$extensionPath . 'Partials/'],
                    layoutRootPaths: [__DIR__ . '/Fixtures/Layouts/'],
                    request: $request,
                ),
            );
        $view->assignMultiple($variables);

        return $view->render('AdminModule/Mfa');
    }

    private static function policy(bool $overridden, bool $withPasskey): MfaSystemPolicy
    {
        $providers = ['totp' => new MfaProviderInfo('totp', 'Time-based one-time password', true)];

        if ($withPasskey) {
            $providers['passkey'] = new MfaProviderInfo('passkey', 'Passkey', true);
        }

        return new MfaSystemPolicy(
            requireMfa: MfaSetting::fromValues(
                'BE/requireMfa',
                '1',
                '0',
                $overridden ? ['runtime' => '1', 'stored' => '0'] : ['stored' => '1'],
            ),
            recommendedMfaProvider: MfaSetting::fromValues('BE/recommendedMfaProvider', 'totp', 'totp'),
            extensionSettings: [
                MfaSetting::fromValues(
                    MfaDiagnosisService::EXTENSION_SETTINGS_PATH . 'skipMfaOnPasskeyAuth',
                    '0',
                    '1',
                    ['runtime' => '0', 'stored' => '0'],
                    MfaSettingSource::ExtensionConfiguration,
                ),
            ],
            skipMfaOnPasskeyAuth: false,
            providers: $providers,
        );
    }

    /**
     * @param list<string> $active
     * @param list<string> $locked
     * @param list<int>    $groupUids
     */
    private static function user(
        bool $isAdmin,
        array $active,
        array $locked,
        ?EnforcementLevel $enforcement = EnforcementLevel::Required,
        string $tsConfigIncludes = '',
        int $uid = 1,
        string $username = 'admin',
        array $groupUids = [3],
    ): MfaUserFacts {
        return new MfaUserFacts(
            uid: $uid,
            username: $username,
            isAdmin: $isAdmin,
            isSystemMaintainer: false,
            groupUids: $groupUids,
            groupMfaProviders: 'totp',
            mergedTsConfig: new MfaTsConfig(),
            ownTsConfig: new MfaTsConfig(),
            activeProviders: $active,
            lockedProviders: $locked,
            enforcement: $enforcement ?? EnforcementLevel::Off,
            hasPasskeys: true,
            firstProvider: $active[0] ?? '',
            tsConfigIncludes: $tsConfigIncludes,
            enforcementKnown: $enforcement instanceof EnforcementLevel,
        );
    }
}
