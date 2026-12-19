<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Domain\Dto;

use Netresearch\NrPasskeysBe\Domain\Enum\MfaSettingSource;

use function array_key_exists;

/**
 * One system or extension setting: the value in effect, the value stored in
 * settings.php and whether the two differ.
 *
 * Values are normalised to strings so that a value set as int at runtime
 * compares equal to the same value stored as string. Extension settings show
 * booleans as "1" and "0"; a system setting is cast as the core casts it, so a
 * runtime false for BE/recommendedMfaProvider reads as "".
 */
final readonly class MfaSetting
{
    /** The value in settings.php, null if settings.php does not set the key. */
    public ?string $storedValue;

    public bool $overriddenAtRuntime;

    /**
     * @param array{runtime?: string, stored?: string} $values
     */
    private function __construct(
        public string $path,
        public string $effectiveValue,
        public string $defaultValue,
        array $values,
        public MfaSettingSource $storedSource,
    ) {
        $this->storedValue         = $values['stored'] ?? null;
        $this->overriddenAtRuntime = array_key_exists('runtime', $values) && $values['runtime'] !== ($values['stored'] ?? $defaultValue);
    }

    /**
     * @param string                                   $effective The value the extension or the core uses
     * @param string                                   $default   The value that applies when settings.php does not set the key
     * @param array{runtime?: string, stored?: string} $values    The values that are set: "runtime" in $GLOBALS['TYPO3_CONF_VARS'], "stored" in settings.php; a missing key means the key is absent there
     */
    public static function fromValues(
        string $path,
        string $effective,
        string $default,
        array $values = [],
        MfaSettingSource $storedSource = MfaSettingSource::SettingsFile,
    ): self {
        return new self($path, $effective, $default, $values, $storedSource);
    }

    public function source(): MfaSettingSource
    {
        if ($this->overriddenAtRuntime) {
            return MfaSettingSource::Runtime;
        }

        return $this->storedValue !== null ? $this->storedSource : MfaSettingSource::Default;
    }
}
