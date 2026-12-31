<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Service;

use Psr\Log\LoggerInterface;
use Throwable;
use TYPO3\CMS\Core\Authentication\BackendUserAuthentication;
use TYPO3\CMS\Core\Session\Backend\HashableSessionBackendInterface;
use TYPO3\CMS\Core\Session\Backend\SessionBackendInterface;
use TYPO3\CMS\Core\Session\SessionManager;

use function count;
use function in_array;
use function is_array;
use function is_numeric;
use function is_resource;
use function is_string;
use function restore_error_handler;
use function set_error_handler;
use function stream_get_contents;
use function unserialize;

/**
 * Ends the backend sessions of a user after one of the user's passkeys is
 * removed or revoked.
 */
final readonly class UserSessionService
{
    public function __construct(private SessionManager $sessionManager, private LoggerInterface $logger) {}

    /**
     * End all sessions of the user, also those in which the user works as
     * another user in switch-user mode. The current session always stays. When
     * it belongs to the user, it gets a new ID, and the cookie follows.
     *
     * The passkey is already gone when this runs, so nothing is thrown: the
     * caller reports open sessions beside the result of the removal.
     *
     * @return bool false when sessions are still open
     */
    public function endSessions(int $beUserUid): bool
    {
        $backendUser = $GLOBALS['BE_USER'] ?? null;
        $actingUser  = $backendUser instanceof BackendUserAuthentication ? $backendUser : null;

        try {
            $backend = $this->sessionManager->getSessionBackend('BE');
            $this->sessionManager->invalidateAllSessionsByUserId($backend, $beUserUid, $actingUser);

            foreach ($this->openSessions($backend, $beUserUid, $actingUser) as $session) {
                if ($session['isSwitched'] && is_string($session['id'])) {
                    $backend->remove($session['id']);
                }
            }

            $stillOpen = count($this->openSessions($backend, $beUserUid, $actingUser));
        } catch (Throwable $e) {
            $this->logger->error(
                'Backend sessions could not be ended',
                ['be_user_uid' => $beUserUid, 'error' => $e->getMessage()],
            );

            return false;
        }

        if ($stillOpen > 0) {
            $this->logger->error(
                'Backend sessions could not be ended',
                ['be_user_uid' => $beUserUid, 'open_sessions' => $stillOpen],
            );

            return false;
        }

        return true;
    }

    /**
     * The sessions of the user, without the current session of the acting user.
     * In switch-user mode a session belongs to the target user, and its data
     * names the original user.
     *
     * @return list<array{id: mixed, isSwitched: bool}>
     */
    private function openSessions(
        SessionBackendInterface $backend,
        int $beUserUid,
        ?BackendUserAuthentication $actingUser,
    ): array {
        $current = $actingUser
            ?->getSession()
            ->getIdentifier() ?? '';
        $keep = [$current];

        if ($current !== '' && $backend instanceof HashableSessionBackendInterface) {
            $keep[] = $backend->hash($current);
        }

        $open = [];

        foreach ($backend->getAll() as $session) {
            if (!is_array($session) || in_array($session['ses_id'] ?? null, $keep, true)) {
                continue;
            }

            $owner      = $session['ses_userid'] ?? null;
            $isSwitched = $this->originalUserUid($session['ses_data'] ?? null) === $beUserUid;

            if ($isSwitched || is_numeric($owner) && (int) $owner === $beUserUid) {
                $open[] = ['id' => $session['ses_id'] ?? null, 'isSwitched' => $isSwitched];
            }
        }

        return $open;
    }

    /**
     * @return int|null the user who switched, null without switch-user mode
     *                  and for data that cannot be read
     */
    private function originalUserUid(mixed $sessionData): ?int
    {
        // PostgreSQL returns a binary column as a stream.
        if (is_resource($sessionData)) {
            $sessionData = stream_get_contents($sessionData);
        }

        if (!is_string($sessionData)) {
            return null;
        }

        // unserialize() raises a warning for broken data, which TYPO3 can turn
        // into an exception.
        set_error_handler(static fn (): bool => true);

        try {
            // nosemgrep: unserialize-use -- no classes allowed, and the data comes from TYPO3's session storage
            $data = unserialize($sessionData, ['allowed_classes' => false]);
        } finally {
            restore_error_handler();
        }

        $uid = is_array($data) ? $data['backuserid'] ?? null : null;

        return is_numeric($uid) ? (int) $uid : null;
    }
}
