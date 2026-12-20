<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Domain\Dto;

use Netresearch\NrPasskeysBe\Domain\Enum\MfaFixDisposition;
use Netresearch\NrPasskeysBe\Domain\Enum\MfaFixReason;
use Netresearch\NrPasskeysBe\Domain\Enum\MfaFixTarget;

use function implode;

/**
 * One change of the MFA fix: where it is stored, the value now and the value
 * after the fix, and what the module does with it.
 */
final readonly class MfaFixChange
{
    public function __construct(
        public MfaFixTarget $target,
        /** Settings path (BE/recommendedMfaProvider), field name (mfa_providers) or TSconfig key. */
        public string $path,
        public string $oldValue,
        public string $newValue,
        public MfaFixDisposition $disposition,
        public MfaFixReason $reason = MfaFixReason::None,
        /** Group or user uid; 0 for settings and for TSconfig outside records. */
        public int $recordUid = 0,
        public string $recordTitle = '',
        /** "group" or "user" for a TSconfig change, empty otherwise. */
        public string $recordTable = '',
        public bool $recordHidden = false,
        /** Code to apply the change by hand: PHP for additional.php or TSconfig. */
        public string $snippet = '',
    ) {}

    /**
     * Everything that makes the change what it is. Two plans with the same
     * keys make the same writes.
     */
    public function key(): string
    {
        return implode(
            "\x1f",
            [
                $this->target->value,
                $this->recordTable,
                (string) $this->recordUid,
                $this->path,
                $this->oldValue,
                $this->newValue,
                $this->disposition->value,
                $this->reason->value,
            ],
        );
    }
}
