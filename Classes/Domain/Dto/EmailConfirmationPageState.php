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
    ) {
        $this->failure = $failed ? $failure : null;
    }
}
