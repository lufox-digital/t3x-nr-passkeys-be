<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Tests\Unit\EventListener;

use Netresearch\NrPasskeysBe\Configuration\ExtensionConfiguration;
use Netresearch\NrPasskeysBe\EventListener\InjectSudoModePasskey;
use Netresearch\NrPasskeysBe\Service\ExtensionConfigurationService;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use TYPO3\CMS\Backend\Controller\Event\AfterBackendPageRenderEvent;
use TYPO3\CMS\Core\Page\PageRenderer;
use TYPO3\CMS\Core\View\ViewInterface;

#[CoversClass(InjectSudoModePasskey::class)]
final class InjectSudoModePasskeyTest extends TestCase
{
    #[Test]
    public function theModuleItsLabelsAndTheChallengeLifetimeAreLoaded(): void
    {
        $pageRenderer = $this->createMock(PageRenderer::class);
        $pageRenderer
            ->expects(self::once())
            ->method('loadJavaScriptModule')
            ->with(
                '@netresearch/nr-passkeys-be/SudoModePasskey.js',
            );
        $pageRenderer
            ->expects(self::once())
            ->method('addInlineLanguageLabelFile')
            ->with(
                'EXT:nr_passkeys_be/Resources/Private/Language/locallang.xlf',
                'js.',
            );
        $pageRenderer
            ->expects(self::once())
            ->method('addInlineSetting')
            ->with(
                'NrPasskeysBe',
                'challengeTtlSeconds',
                30,
            );
        $configService = $this->createMock(ExtensionConfigurationService::class);
        $configService
            ->method('getConfiguration')
            ->willReturn(new ExtensionConfiguration(challengeTtlSeconds: 30));

        (new InjectSudoModePasskey($pageRenderer, $configService))(
            new AfterBackendPageRenderEvent('<html></html>', $this->createMock(ViewInterface::class))
        );
    }
}
