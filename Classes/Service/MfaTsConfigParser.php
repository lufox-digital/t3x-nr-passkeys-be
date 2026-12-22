<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Service;

use Netresearch\NrPasskeysBe\Domain\Dto\MfaTsConfig;
use TYPO3\CMS\Core\TypoScript\IncludeTree\IncludeNode\IncludeConditionInterface;
use TYPO3\CMS\Core\TypoScript\IncludeTree\IncludeNode\IncludeInterface;
use TYPO3\CMS\Core\TypoScript\IncludeTree\StringTreeBuilder;
use TYPO3\CMS\Core\TypoScript\IncludeTree\Traverser\ConditionVerdictAwareIncludeTreeTraverser;
use TYPO3\CMS\Core\TypoScript\IncludeTree\Visitor\IncludeTreeAstBuilderVisitor;
use TYPO3\CMS\Core\TypoScript\IncludeTree\Visitor\IncludeTreeVisitorInterface;
use TYPO3\CMS\Core\TypoScript\Tokenizer\TokenizerInterface;
use TYPO3\CMS\Core\TypoScript\TypoScriptStringFactory;
use TYPO3\CMS\Core\Utility\GeneralUtility;

use function trim;

/**
 * Parses the TSconfig field of one group or user record alone, to name where a
 * value is set: once without its condition blocks and once with all of them
 * applied. A value that a condition block sets or changes is marked
 * conditional, not read as a value of the record. Included files are named by
 * the caller, not parsed. Reads only, writes nothing.
 */
final readonly class MfaTsConfigParser
{
    private const TSCONFIG_PARSER_NAME = 'nr-passkeys-be-mfa-diagnosis';

    public function __construct(
        private TypoScriptStringFactory $typoScriptStringFactory,
        private StringTreeBuilder $stringTreeBuilder,
        private TokenizerInterface $tokenizer,
    ) {}

    public function parse(string $tsConfig): MfaTsConfig
    {
        if (trim($tsConfig) === '') {
            return new MfaTsConfig();
        }

        return MfaTsConfig::fromTsConfigArrays(
            $this->parseWithoutConditions($tsConfig),
            $this->typoScriptStringFactory
                ->parseFromStringWithIncludes(self::TSCONFIG_PARSER_NAME, $tsConfig)
                ->toArray(),
        );
    }

    /**
     * The field parsed as parseFromStringWithIncludes() parses it, but with
     * every condition block, [ELSE] included, left out: the verdict of each
     * condition is set to false before the traverser reaches its body.
     *
     * @return array<array-key, mixed>
     */
    private function parseWithoutConditions(string $tsConfig): array
    {
        $includeTree = $this->stringTreeBuilder->getTreeFromString(self::TSCONFIG_PARSER_NAME, $tsConfig, $this->tokenizer);
        $astBuilder  = GeneralUtility::makeInstance(IncludeTreeAstBuilderVisitor::class);
        $noCondition = new class implements IncludeTreeVisitorInterface {
            public function visitBeforeChildren(IncludeInterface $include, int $currentDepth): void
            {
                if ($include instanceof IncludeConditionInterface) {
                    $include->setConditionVerdict(false);
                }
            }

            public function visit(IncludeInterface $include, int $currentDepth): void {}
        };

        (new ConditionVerdictAwareIncludeTreeTraverser())->traverse($includeTree, [$noCondition, $astBuilder]);

        return $astBuilder
            ->getAst()
            ->toArray();
    }
}
