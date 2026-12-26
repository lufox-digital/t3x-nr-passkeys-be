<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Service;

use Doctrine\DBAL\ParameterType;
use Netresearch\NrPasskeysBe\Domain\Enum\CredentialRemovalResult;
use Netresearch\NrPasskeysBe\Domain\Enum\UserVerificationState;
use Netresearch\NrPasskeysBe\Domain\Model\Credential;
use Psr\Log\LoggerInterface;
use TYPO3\CMS\Core\Database\Connection;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\Database\Query\QueryBuilder;

use function array_map;
use function is_numeric;
use function time;

/**
 * Data access layer for WebAuthn passkey credentials (tx_nrpasskeysbe_credential).
 */
final readonly class CredentialRepository
{
    private const TABLE = 'tx_nrpasskeysbe_credential';

    public function __construct(private ConnectionPool $connectionPool, private LoggerInterface $logger) {}

    public function findByCredentialId(string $credentialId): ?Credential
    {
        $queryBuilder = $this->getQueryBuilder();
        $row          = $queryBuilder
            ->select('*')
            ->from(self::TABLE)
            ->where(
                $queryBuilder
                    ->expr()
                    ->eq(
                        'credential_id',
                        // credential_id is varbinary; bind as BINARY so the value matches
                        // regardless of DB engine. On SQLite a string-bound param is a TEXT
                        // storage class and never equals the BLOB the value is stored as.
                        $queryBuilder->createNamedParameter($credentialId, ParameterType::BINARY),
                    ),
                $queryBuilder
                    ->expr()
                    ->eq('deleted', 0),
            )
            ->executeQuery()
            ->fetchAssociative();

        if ($row === false) {
            return null;
        }

        return Credential::fromArray($row);
    }

    /**
     * Whether this store knows the credential ID and no longer accepts it: a user
     * or an administrator removed or revoked it. False for an ID the store has never
     * seen, which can be a valid passkey of another site or port with the same
     * relying party ID.
     */
    public function isRetired(string $credentialId): bool
    {
        $queryBuilder = $this->getQueryBuilder();
        $queryBuilder
            ->getRestrictions()
            ->removeAll();

        return $queryBuilder
            ->select('uid')
            ->from(self::TABLE)
            ->where(
                $queryBuilder
                    ->expr()
                    ->eq(
                        'credential_id',
                        // BINARY for the reason given in findByCredentialId().
                        $queryBuilder->createNamedParameter($credentialId, ParameterType::BINARY),
                    ),
                $queryBuilder
                    ->expr()
                    ->or(
                        $queryBuilder
                            ->expr()
                            ->eq('deleted', 1),
                        $queryBuilder
                            ->expr()
                            ->gt('revoked_at', 0),
                    ),
            )
            ->executeQuery()
            ->fetchOne() !== false;
    }

    /**
     * @return list<Credential>
     */
    public function findByBeUser(int $beUserUid): array
    {
        $queryBuilder = $this->getQueryBuilder();
        $rows         = $queryBuilder
            ->select('*')
            ->from(self::TABLE)
            ->where(
                $queryBuilder
                    ->expr()
                    ->eq(
                        'be_user',
                        $queryBuilder->createNamedParameter($beUserUid, ParameterType::INTEGER),
                    ),
                $queryBuilder
                    ->expr()
                    ->eq('deleted', 0),
                $queryBuilder
                    ->expr()
                    ->eq('revoked_at', 0),
            )
            ->orderBy('created_at', 'DESC')
            ->executeQuery()
            ->fetchAllAssociative();

        return array_map(Credential::fromArray(...), $rows);
    }

    public function save(Credential $credential): int
    {
        $connection = $this->connectionPool->getConnectionForTable(self::TABLE);
        $now        = time();
        $data       = $credential->toArray();
        unset($data['uid']);
        $data['tstamp']     = $now;
        $data['crdate']     = $now;
        $data['created_at'] = $now;

        // Bind the binary columns by their schema type so the stored storage class
        // matches what findByCredentialId() queries with (cross-DB; see SQLite note there).
        $connection->insert(
            self::TABLE,
            $data,
            [
                'credential_id'   => ParameterType::BINARY,
                'public_key_cose' => ParameterType::LARGE_OBJECT,
                'user_handle'     => ParameterType::BINARY,
            ],
        );
        $uid = (int) $connection->lastInsertId();
        $this->logger->info(
            'Passkey credential created',
            ['credentialUid' => $uid, 'beUser' => $credential->getBeUser()],
        );

        return $uid;
    }

    public function updateLastUsed(int $uid): void
    {
        $connection = $this->connectionPool->getConnectionForTable(self::TABLE);
        $now        = time();
        $connection->update(self::TABLE, ['last_used_at' => $now, 'tstamp' => $now], ['uid' => $uid]);
    }

    public function updateSignCount(int $uid, int $newCount): void
    {
        $connection = $this->connectionPool->getConnectionForTable(self::TABLE);
        $connection->update(self::TABLE, ['sign_count' => $newCount, 'tstamp' => time()], ['uid' => $uid]);

        $this->logger->debug('Credential sign count updated', ['credentialUid' => $uid, 'newSignCount' => $newCount]);
    }

    /**
     * Stores that the authenticator did user verification at an assertion.
     */
    public function markUserVerified(int $uid): void
    {
        $connection = $this->connectionPool->getConnectionForTable(self::TABLE);
        $connection->update(self::TABLE, ['user_verified' => 1, 'tstamp' => time()], ['uid' => $uid]);
    }

    public function updateLabel(int $uid, string $label): void
    {
        $connection = $this->connectionPool->getConnectionForTable(self::TABLE);
        $connection->update(self::TABLE, ['label' => $label, 'tstamp' => time()], ['uid' => $uid]);
    }

    public function removeOwned(int $uid, int $ownerUid, bool $protectLast): bool
    {
        return $this->removeOwnedWithResult($uid, $ownerUid, $protectLast) === CredentialRemovalResult::Removed;
    }

    /**
     * @param bool $keepUserVerifyingKey Refuse the removal of a passkey that can pass a challenge requiring user
     *                                   verification (flag 1 or unknown) while no other active passkey of the
     *                                   owner can pass it
     */
    public function removeOwnedWithResult(
        int $uid,
        int $ownerUid,
        bool $protectLast,
        bool $keepUserVerifyingKey = false,
    ): CredentialRemovalResult {
        $db = $this->connectionPool->getConnectionForTable(self::TABLE);

        return $db->transactional(
            function () use ($db, $uid, $ownerUid, $protectLast, $keepUserVerifyingKey): CredentialRemovalResult {
                // Serialize removals before counting the remaining active credentials.
                $lock = $db->createQueryBuilder();
                $lock
                    ->update(self::TABLE)
                    ->set('revoked_at', $db->quoteIdentifier('revoked_at'), false)
                    ->where(
                        $lock
                            ->expr()
                            ->eq('be_user', $lock->createNamedParameter($ownerUid, ParameterType::INTEGER)),
                    )
                    ->executeStatement();

                $target  = ['uid' => $uid, 'be_user' => $ownerUid, 'revoked_at' => 0, 'deleted' => 0];
                $refusal = null;

                if ($protectLast && $this->countByBeUser($ownerUid) <= 1) {
                    $refusal = $this->lastKeyRefusal($db, $target);
                } elseif ($keepUserVerifyingKey) {
                    $refusal = $this->userVerifyingKeyRefusal($db, $target, $uid, $ownerUid);
                }

                return $refusal ?? ($db->update(self::TABLE, ['deleted' => 1, 'tstamp' => time()], $target) === 1 ? CredentialRemovalResult::Removed : CredentialRemovalResult::NotFound);
            },
        );
    }

    /**
     * @param array<string, int> $target
     */
    private function lastKeyRefusal(Connection $db, array $target): CredentialRemovalResult
    {
        return $db
            ->select(['uid'], self::TABLE, $target)
            ->fetchOne() === false ? CredentialRemovalResult::NotFound : CredentialRemovalResult::LastKey;
    }

    /**
     * The refusal when the passkey can pass a challenge requiring user verification and no other active passkey
     * of the owner can; null when the removal may proceed. A passkey that cannot pass the challenge takes no
     * ability away.
     *
     * @param array<string, int> $target
     */
    private function userVerifyingKeyRefusal(
        Connection $db,
        array $target,
        int $uid,
        int $ownerUid,
    ): ?CredentialRemovalResult {
        $flag = $db
            ->select(['user_verified'], self::TABLE, $target)
            ->fetchAssociative();

        if ($flag === false) {
            return CredentialRemovalResult::NotFound;
        }

        $canPass = UserVerificationState::fromValue($flag['user_verified'] ?? null) !== UserVerificationState::Unverified;

        return $canPass && $this->countUserVerifyingByBeUserExcept($ownerUid, $uid) === 0 ? CredentialRemovalResult::NoUserVerifyingKeyLeft : null;
    }

    public function delete(int $uid): void
    {
        $connection = $this->connectionPool->getConnectionForTable(self::TABLE);
        $connection->update(self::TABLE, ['deleted' => 1, 'tstamp' => time()], ['uid' => $uid]);

        $this->logger->info('Passkey credential deleted (soft delete)', ['credentialUid' => $uid]);
    }

    public function revoke(int $uid, int $adminUid): void
    {
        $connection = $this->connectionPool->getConnectionForTable(self::TABLE);
        $now        = time();
        $connection->update(
            self::TABLE,
            ['revoked_at' => $now, 'revoked_by' => $adminUid, 'tstamp' => $now],
            ['uid' => $uid],
        );
        $this->logger->warning(
            'Passkey credential revoked',
            ['credentialUid' => $uid, 'revokedByAdminUid' => $adminUid],
        );
    }

    public function countByBeUser(int $beUserUid): int
    {
        $queryBuilder = $this->getQueryBuilder();
        $result       = $queryBuilder
            ->count('uid')
            ->from(self::TABLE)
            ->where(
                $queryBuilder
                    ->expr()
                    ->eq(
                        'be_user',
                        $queryBuilder->createNamedParameter($beUserUid, ParameterType::INTEGER),
                    ),
                $queryBuilder
                    ->expr()
                    ->eq('deleted', 0),
                $queryBuilder
                    ->expr()
                    ->eq('revoked_at', 0),
            )
            ->executeQuery()
            ->fetchOne();

        return is_numeric($result) ? (int) $result : 0;
    }

    /**
     * Active passkeys of the user other than $exceptUid that can pass a
     * challenge requiring user verification: the flag is 1 or unknown.
     */
    public function countUserVerifyingByBeUserExcept(int $beUserUid, int $exceptUid): int
    {
        $queryBuilder = $this->getQueryBuilder();
        $result       = $queryBuilder
            ->count('uid')
            ->from(self::TABLE)
            ->where(
                $queryBuilder
                    ->expr()
                    ->eq(
                        'be_user',
                        $queryBuilder->createNamedParameter($beUserUid, ParameterType::INTEGER),
                    ),
                $queryBuilder
                    ->expr()
                    ->neq('uid', $queryBuilder->createNamedParameter($exceptUid, ParameterType::INTEGER)),
                $queryBuilder
                    ->expr()
                    ->eq('deleted', 0),
                $queryBuilder
                    ->expr()
                    ->eq('revoked_at', 0),
                $queryBuilder
                    ->expr()
                    ->or(
                        $queryBuilder
                            ->expr()
                            ->isNull('user_verified'),
                        $queryBuilder
                            ->expr()
                            ->eq('user_verified', 1),
                    ),
            )
            ->executeQuery()
            ->fetchOne();

        return is_numeric($result) ? (int) $result : 0;
    }

    /**
     * countByBeUser() for all backend users in one query.
     *
     * @return array<int, int> Number of credentials that are neither deleted nor revoked, keyed by be_users uid; users without one are missing
     */
    public function countPerBeUser(): array
    {
        $queryBuilder = $this->getQueryBuilder();
        $rows         = $queryBuilder
            ->select('be_user')
            ->addSelectLiteral($queryBuilder
                ->expr()
                ->count('uid', 'credentials'))
            ->from(
                self::TABLE,
            )
            ->where($queryBuilder
                    ->expr()
                    ->eq('deleted', 0), $queryBuilder
                    ->expr()
                    ->eq('revoked_at', 0))
            ->groupBy('be_user')
            ->executeQuery()
            ->fetchAllAssociative();
        $counts = [];

        foreach ($rows as $row) {
            $uid   = $row['be_user'] ?? null;
            $count = $row['credentials'] ?? null;

            if (is_numeric($uid) && is_numeric($count)) {
                $counts[(int) $uid] = (int) $count;
            }
        }

        return $counts;
    }

    /**
     * @return list<Credential>
     */
    public function findAllByBeUser(int $beUserUid): array
    {
        $queryBuilder = $this->getQueryBuilder();
        $rows         = $queryBuilder
            ->select('*')
            ->from(self::TABLE)
            ->where(
                $queryBuilder
                    ->expr()
                    ->eq(
                        'be_user',
                        $queryBuilder->createNamedParameter($beUserUid, ParameterType::INTEGER),
                    ),
                $queryBuilder
                    ->expr()
                    ->eq('deleted', 0),
            )
            ->orderBy('created_at', 'DESC')
            ->executeQuery()
            ->fetchAllAssociative();

        return array_map(Credential::fromArray(...), $rows);
    }

    public function findByUidAndBeUser(int $uid, int $beUserUid): ?Credential
    {
        $queryBuilder = $this->getQueryBuilder();
        $row          = $queryBuilder
            ->select('*')
            ->from(self::TABLE)
            ->where(
                $queryBuilder
                    ->expr()
                    ->eq('uid', $queryBuilder->createNamedParameter($uid, ParameterType::INTEGER)),
                $queryBuilder
                    ->expr()
                    ->eq(
                        'be_user',
                        $queryBuilder->createNamedParameter($beUserUid, ParameterType::INTEGER),
                    ),
                $queryBuilder
                    ->expr()
                    ->eq('deleted', 0),
            )
            ->executeQuery()
            ->fetchAssociative();

        if ($row === false) {
            return null;
        }

        return Credential::fromArray($row);
    }

    private function getQueryBuilder(): QueryBuilder
    {
        return $this->connectionPool->getQueryBuilderForTable(self::TABLE);
    }
}
