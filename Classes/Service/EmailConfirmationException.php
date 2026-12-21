<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Service;

use Netresearch\NrPasskeysBe\Domain\Enum\EmailConfirmationFailure;
use RuntimeException;

/**
 * An email confirmation step that did not succeed. The caller shows the
 * failure to the user and lets no second factor be set up.
 */
final class EmailConfirmationException extends RuntimeException
{
    public function __construct(
        public readonly EmailConfirmationFailure $failure,
        public readonly int $waitSeconds = 0,
    ) {
        parent::__construct('Email confirmation failed: ' . $failure->value, 1700000070);
    }
}
