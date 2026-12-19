<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Domain\Dto;

/**
 * Result of a confirmation: either nothing was applied because the state
 * changed since the preview (stale, with the new plan), or the outcome of
 * every change of the plan.
 */
final readonly class MfaFixResult
{
    /**
     * @param list<MfaFixOutcome> $outcomes
     */
    private function __construct(public MfaFixPlan $plan, public bool $stale, public array $outcomes) {}

    public static function stale(MfaFixPlan $currentPlan): self
    {
        return new self($currentPlan, true, []);
    }

    /**
     * @param list<MfaFixOutcome> $outcomes
     */
    public static function applied(MfaFixPlan $plan, array $outcomes): self
    {
        return new self($plan, false, $outcomes);
    }
}
