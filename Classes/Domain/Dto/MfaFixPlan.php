<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Domain\Dto;

use Netresearch\NrPasskeysBe\Domain\Enum\MfaFixDisposition;

use function array_filter;
use function array_map;
use function array_values;
use function hash;
use function implode;

/**
 * The changes the MFA fix would make for a request, computed from the current
 * state. The fingerprint identifies the set: the confirmation applies a plan
 * only when the plan computed again has the fingerprint of the preview.
 */
final readonly class MfaFixPlan
{
    /**
     * @param list<MfaFixChange>        $changes
     * @param list<string>              $errors         Label keys of invalid form values; a plan with errors has no changes
     * @param list<MfaFixUncoveredUser> $uncoveredUsers
     */
    public function __construct(
        public MfaFixRequest $request,
        public array $changes,
        public array $errors = [],
        public array $uncoveredUsers = [],
    ) {}

    /**
     * @return list<MfaFixChange>
     */
    public function writableChanges(): array
    {
        return array_values(
            array_filter(
                $this->changes,
                static fn (MfaFixChange $change): bool => $change->disposition === MfaFixDisposition::Write,
            ),
        );
    }

    public function canApply(): bool
    {
        return $this->errors === [] && $this->writableChanges() !== [];
    }

    public function fingerprint(): string
    {
        $request = $this->request->toParameters();

        return hash(
            'sha256',
            implode(
                "\x1e",
                [
                    $request['goal'],
                    (string) $request['groupUid'],
                    $request['level'],
                    (string) $request['graceDays'],
                    ...array_map(static fn (MfaFixChange $change): string => $change->key(), $this->changes),
                ],
            ),
        );
    }
}
