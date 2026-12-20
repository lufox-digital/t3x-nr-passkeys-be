<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Domain\Dto;

use Netresearch\NrPasskeysBe\Domain\Enum\MfaFixGoal;

use function is_numeric;
use function is_string;
use function trim;

/**
 * The goal and the form values the administrator chose. Values are kept as
 * sent; the planner validates them.
 */
final readonly class MfaFixRequest
{
    public function __construct(
        public MfaFixGoal $goal,
        public int $groupUid = 0,
        public string $level = '',
        public int $graceDays = 0,
    ) {}

    /**
     * Build the request from the parameters of a form or a link. An unknown
     * goal becomes the goal "second factor".
     *
     * @param array<array-key, mixed> $parameters
     */
    public static function fromParameters(array $parameters): self
    {
        $goal = MfaFixGoal::tryFrom(self::string($parameters['goal'] ?? '')) ?? MfaFixGoal::SecondFactor;

        return new self(
            goal: $goal,
            groupUid: self::int($parameters['groupUid'] ?? 0),
            level: self::string($parameters['level'] ?? ''),
            graceDays: self::int($parameters['graceDays'] ?? 0),
        );
    }

    /**
     * @return array{goal: string, groupUid: int, level: string, graceDays: int}
     */
    public function toParameters(): array
    {
        return [
            'goal'      => $this->goal->value,
            'groupUid'  => $this->groupUid,
            'level'     => $this->level,
            'graceDays' => $this->graceDays,
        ];
    }

    private static function string(mixed $value): string
    {
        return is_string($value) ? trim($value) : '';
    }

    private static function int(mixed $value): int
    {
        return is_numeric($value) ? (int) $value : 0;
    }
}
