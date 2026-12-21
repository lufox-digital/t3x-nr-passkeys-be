<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Domain\Dto;

use Netresearch\NrPasskeysBe\Domain\Enum\EmailConfirmationFailure;

/**
 * What the email confirmation page shows.
 */
final readonly class EmailConfirmationPageState
{
    /** The identifiers of MFA providers that the forms of the page may carry. */
    public const PROVIDER_PATTERN = '/^[A-Za-z0-9_.-]{1,64}$/';

    /** The reason the last entry or request was refused; null when nothing was refused. */
    public ?EmailConfirmationFailure $failure;

    /**
     * @param EmailConfirmationFailure $failure Read only when $failed is true
     * @param bool                     $failed  Whether the last entry or request was refused
     */
    public function __construct(
        public string $nonce,
        public bool $codePending,
        public bool $sent,
        EmailConfirmationFailure $failure,
        bool $failed,
        public int $waitSeconds,
        public string $cancelUrl,
        public string $cancelLabel,
        public string $provider,
    ) {
        $this->failure = $failed ? $failure : null;
    }
}
