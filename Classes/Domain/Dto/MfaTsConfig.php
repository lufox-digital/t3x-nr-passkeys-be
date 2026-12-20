<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Domain\Dto;

use TYPO3\CMS\Core\Utility\GeneralUtility;

use function in_array;
use function is_array;
use function is_scalar;

/**
 * The TSconfig options auth.mfa.required, auth.mfa.disableProviders and
 * auth.mfa.recommendedProvider, as raw strings. A property is null when the
 * option is not set; an option set to an empty string is set.
 *
 * For the TSconfig field of one record, the properties hold the values set
 * outside condition blocks, and $conditionalOptions names the options that a
 * condition block of the field sets or changes: their value depends on a
 * condition the view does not evaluate.
 */
final readonly class MfaTsConfig
{
    public ?string $required;

    public ?string $disableProviders;

    public ?string $recommendedProvider;

    /**
     * @param array{required?: string, disableProviders?: string, recommendedProvider?: string} $options            The options that are set; a missing key means not set
     * @param list<string>                                                                        $conditionalOptions Options a condition block sets or changes
     */
    public function __construct(array $options = [], public array $conditionalOptions = [])
    {
        $this->required            = $options['required'] ?? null;
        $this->disableProviders    = $options['disableProviders'] ?? null;
        $this->recommendedProvider = $options['recommendedProvider'] ?? null;
    }

    /**
     * @param array<array-key, mixed> $tsConfig A parsed TSconfig array (with dots, as getTSConfig() returns it)
     */
    public static function fromTsConfigArray(array $tsConfig): self
    {
        return new self(self::options($tsConfig));
    }

    /**
     * The options of one TSconfig field: the values outside condition blocks,
     * and as conditional the options whose value differs once every condition
     * block is applied.
     *
     * @param array<array-key, mixed> $unconditional The field parsed without condition blocks
     * @param array<array-key, mixed> $allBlocks     The field parsed with every condition block applied
     */
    public static function fromTsConfigArrays(array $unconditional, array $allBlocks): self
    {
        $options     = self::options($unconditional);
        $withBlocks  = self::options($allBlocks);
        $conditional = [];

        foreach (['required', 'disableProviders', 'recommendedProvider'] as $option) {
            if (($options[$option] ?? null) !== ($withBlocks[$option] ?? null)) {
                $conditional[] = $option;
            }
        }

        return new self($options, $conditional);
    }

    /**
     * Whether a condition block of the field sets or changes the option.
     */
    public function isConditional(string $option): bool
    {
        return in_array($option, $this->conditionalOptions, true);
    }

    /**
     * @param array<array-key, mixed> $tsConfig
     *
     * @return array{required?: string, disableProviders?: string, recommendedProvider?: string}
     */
    private static function options(array $tsConfig): array
    {
        $auth = $tsConfig['auth.'] ?? null;
        $mfa  = is_array($auth) ? $auth['mfa.'] ?? null : null;

        if (!is_array($mfa)) {
            return [];
        }

        $options = [];

        foreach (['required', 'disableProviders', 'recommendedProvider'] as $option) {
            if (is_scalar($mfa[$option] ?? null)) {
                $options[$option] = (string) $mfa[$option];
            }
        }

        return $options;
    }

    /**
     * The verdict of auth.mfa.required as the core reads it: a bool cast of the
     * string, or null if the option is not set and the global setting applies.
     */
    public function requiredFlag(): ?bool
    {
        return $this->required === null ? null : (bool) $this->required;
    }

    /**
     * Whether auth.mfa.disableProviders lists the provider, compared like the
     * core does (GeneralUtility::inList(), no trimming).
     */
    public function disables(string $identifier): bool
    {
        return GeneralUtility::inList($this->disableProviders ?? '', $identifier);
    }

    public function isEmpty(): bool
    {
        return $this->required === null && $this->disableProviders === null && $this->recommendedProvider === null;
    }
}
