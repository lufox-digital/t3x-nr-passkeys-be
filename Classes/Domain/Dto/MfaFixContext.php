<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Domain\Dto;

/**
 * What the signed-in user may change and whether settings.php can be written.
 */
final readonly class MfaFixContext
{
    public function __construct(public bool $isAdmin, public bool $isSystemMaintainer, public bool $settingsWritable) {}
}
