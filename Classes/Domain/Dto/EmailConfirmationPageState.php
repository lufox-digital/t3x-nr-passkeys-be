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
    public function __construct(
        public string $nonce,
        public bool $codePending,
        public bool $sent,
        public ?EmailConfirmationFailure $failure,
        public int $waitSeconds,
        public string $cancelUrl,
        public string $cancelLabel,
    ) {}
}
