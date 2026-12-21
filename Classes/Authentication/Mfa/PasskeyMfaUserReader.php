<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Authentication\Mfa;

use Netresearch\NrPasskeysBe\Service\CredentialRepository;
use TYPO3\CMS\Core\Authentication\AbstractUserAuthentication;
use TYPO3\CMS\Core\Authentication\BackendUserAuthentication;

use function is_array;
use function is_numeric;
use function is_string;

/**
 * Reads the user that the core MFA pages work for, from the record that the
 * core keeps on the authentication object, and counts the user's passkeys.
 */
final readonly class PasskeyMfaUserReader
{
    public function __construct(private CredentialRepository $credentialRepository) {}

    /**
     * The passkey management refuses passkey writes while an administrator
     * impersonates the user; a passkey registered here would sign in as that
     * user without a password.
     */
    public function isSwitchedTo(AbstractUserAuthentication $user): bool
    {
        return $user instanceof BackendUserAuthentication && $user->getOriginalUserIdWhenInSwitchUserMode() !== null;
    }

    public function passkeyCount(AbstractUserAuthentication $user): int
    {
        $uid = $this->uid($user);

        return $uid > 0 ? $this->credentialRepository->countByBeUser($uid) : 0;
    }

    public function uid(AbstractUserAuthentication $user): int
    {
        $uid = is_array($user->user) ? $user->user['uid'] ?? 0 : 0;

        return is_numeric($uid) ? (int) $uid : 0;
    }

    public function username(AbstractUserAuthentication $user): string
    {
        $name = is_array($user->user) ? $user->user['username'] ?? '' : '';

        return is_string($name) ? $name : '';
    }

    public function displayName(AbstractUserAuthentication $user): string
    {
        $realName = is_array($user->user) ? $user->user['realName'] ?? '' : '';

        return is_string($realName) && $realName !== '' ? $realName : $this->username($user);
    }
}
