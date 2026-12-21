<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Domain\Enum;

/** Whether the authenticator did user verification, as recorded for a passkey. */
enum UserVerificationState
{
    case Verified;
    case Unverified;
    case Unknown;

    /** Accept the authenticator data flag or its database representation. */
    public static function fromValue(mixed $value): self
    {
        return match ($value) {
            true, 1, '1'  => self::Verified,
            false, 0, '0' => self::Unverified,
            default       => self::Unknown,
        };
    }

    public function toDatabaseValue(): ?int
    {
        return match ($this) {
            self::Verified   => 1,
            self::Unverified => 0,
            self::Unknown    => null,
        };
    }

    public function toFlag(): ?bool
    {
        return match ($this) {
            self::Verified   => true,
            self::Unverified => false,
            self::Unknown    => null,
        };
    }
}
