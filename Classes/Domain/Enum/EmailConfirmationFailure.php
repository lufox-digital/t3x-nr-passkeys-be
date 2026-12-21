<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Domain\Enum;

/**
 * Why an email confirmation step did not succeed, with the label key and the
 * English text of the message shown to the user.
 */
enum EmailConfirmationFailure: string
{
    /** The account has no valid email address, so no code can be sent. */
    case NoAddress = 'noAddress';

    /** The mail with the code could not be handed to the mail transport. */
    case MailNotSent = 'mailNotSent';

    /** Too many codes were requested; the wait is reported with the failure. */
    case TooManyMails = 'tooManyMails';

    /** Too many wrong entries within the hour; the wait is reported with the failure. */
    case TooManyAttempts = 'tooManyAttempts';

    /** The code was entered wrongly too often and is void. */
    case CodeVoided = 'codeVoided';

    case WrongCode = 'wrongCode';

    case CodeExpired = 'codeExpired';

    /** A code was entered although none was requested. */
    case NoCode = 'noCode';

    public function labelKey(): string
    {
        return 'emailConfirmation.error.' . $this->value;
    }

    /**
     * English message; %s stands for the wait, where the failure has one.
     */
    public function fallback(): string
    {
        return match ($this) {
            self::NoAddress       => 'Your account has no valid email address, so no code can be sent. Ask an administrator to add one. Until then, no second factor can be set up.',
            self::MailNotSent     => 'The email with the code could not be sent. Try again later or ask an administrator.',
            self::TooManyMails    => 'Too many codes were requested. Wait %s before requesting another one.',
            self::TooManyAttempts => 'Too many wrong entries. Wait %s before trying again.',
            self::CodeVoided      => 'Too many wrong entries. This code is void. Request a new one.',
            self::WrongCode       => 'The code is not correct.',
            self::CodeExpired     => 'The code has expired. Request a new one.',
            self::NoCode          => 'Request a code first.',
        };
    }

    public function hasWait(): bool
    {
        return $this === self::TooManyMails || $this === self::TooManyAttempts;
    }
}
