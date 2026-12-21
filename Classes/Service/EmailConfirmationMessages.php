<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Service;

use Netresearch\NrPasskeysBe\Domain\Enum\EmailConfirmationFailure;
use Netresearch\NrPasskeysBe\Utility\TranslationTrait;

use function intdiv;
use function max;
use function sprintf;

/**
 * The user-facing text of a failed email confirmation step, in the language of
 * the backend user.
 *
 * @internal
 */
final readonly class EmailConfirmationMessages
{
    use TranslationTrait;

    /** A wait up to this many seconds is shown in seconds, a longer one in minutes. */
    private const SECONDS_LIMIT = 90;

    public function forFailure(EmailConfirmationFailure $failure, int $waitSeconds = 0): string
    {
        $text = $this->translate($failure->labelKey(), $failure->fallback());

        return $failure->hasWait() ? sprintf($text, $this->waitText($waitSeconds)) : $text;
    }

    private function waitText(int $seconds): string
    {
        if ($seconds <= self::SECONDS_LIMIT) {
            return sprintf($this->translate('emailConfirmation.wait.seconds', '%d seconds'), max(1, $seconds));
        }

        return sprintf($this->translate('emailConfirmation.wait.minutes', '%d minutes'), intdiv($seconds + 59, 60));
    }
}
