<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Domain\Dto;

/**
 * A registered MFA provider: identifier, title (an LLL reference or text) and
 * whether the core accepts it as recommended provider.
 */
final readonly class MfaProviderInfo
{
    public function __construct(public string $identifier, public string $title, public bool $defaultProviderAllowed) {}
}
