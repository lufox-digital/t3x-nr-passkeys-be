<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Domain\Dto;

use Netresearch\NrPasskeysBe\Domain\Enum\MfaFixReason;

/**
 * What became of one change after the confirmation.
 */
final readonly class MfaFixOutcome
{
    public function __construct(
        public MfaFixChange $change,
        public bool $written,
        /** The reason of the change when it was not meant to be written, WriteFailed when the write did not land. */
        public MfaFixReason $reason = MfaFixReason::None,
        /** Error text of the DataHandler or of the settings write, for a failed write. */
        public string $message = '',
    ) {}
}
