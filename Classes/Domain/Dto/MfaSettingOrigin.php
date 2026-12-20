<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Domain\Dto;

use Netresearch\NrPasskeysBe\Domain\Enum\MfaSettingSource;

/**
 * Where a value that causes a conflict is set: the kind of source, the record
 * (group or user uid, 0 for none) and the field or path. A conditional origin
 * sets the value inside a TSconfig condition block, so it is the source only
 * where that condition matches.
 */
final readonly class MfaSettingOrigin
{
    public function __construct(
        public MfaSettingSource $source,
        public string $detail,
        public int $recordUid = 0,
        public string $recordTitle = '',
        public bool $conditional = false,
    ) {}

    public function key(): string
    {
        return $this->source->value . '|' . $this->recordUid . '|' . $this->detail . ($this->conditional ? '|conditional' : '');
    }
}
