<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Domain\Dto;

use TYPO3\CMS\Core\Utility\GeneralUtility;

use function is_array;
use function is_scalar;

/**
 * The TSconfig options auth.mfa.required, auth.mfa.disableProviders and
 * auth.mfa.recommendedProvider, as raw strings. A property is null when the
 * option is not set; an option set to an empty string is set.
 */
final readonly class MfaTsConfig
{
    public ?string $required;

    public ?string $disableProviders;

    public ?string $recommendedProvider;

    /**
     * @param array{required?: string, disableProviders?: string, recommendedProvider?: string} $options The options that are set; a missing key means not set
     */
    public function __construct(array $options = [])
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
        $auth = $tsConfig['auth.'] ?? null;
        $mfa  = is_array($auth) ? $auth['mfa.'] ?? null : null;

        if (!is_array($mfa)) {
            return new self();
        }

        $options = [];

        foreach (['required', 'disableProviders', 'recommendedProvider'] as $option) {
            if (is_scalar($mfa[$option] ?? null)) {
                $options[$option] = (string) $mfa[$option];
            }
        }

        return new self($options);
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
