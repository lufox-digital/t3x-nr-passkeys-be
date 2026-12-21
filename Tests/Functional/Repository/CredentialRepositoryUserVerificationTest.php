<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Tests\Functional\Repository;

use Netresearch\NrPasskeysBe\Domain\Enum\CredentialRemovalResult;
use Netresearch\NrPasskeysBe\Domain\Enum\UserVerificationState;
use Netresearch\NrPasskeysBe\Domain\Model\Credential;
use Netresearch\NrPasskeysBe\Service\CredentialRepository;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use TYPO3\CMS\Core\Cache\Backend\NullBackend;
use TYPO3\TestingFramework\Core\Functional\FunctionalTestCase;

/**
 * The removal rule while the MFA provider "Passkey" is active: a passkey stays
 * unless another active passkey of the user can pass the challenge, which
 * always requires user verification. A passkey with an unknown flag (stored
 * before the flag existed) counts as able to pass.
 */
#[CoversClass(CredentialRepository::class)]
final class CredentialRepositoryUserVerificationTest extends FunctionalTestCase
{
    protected array $coreExtensionsToLoad = ['setup'];

    protected array $testExtensionsToLoad = ['netresearch/nr-passkeys-be'];

    protected array $configurationToUseInTestInstance = [
        'SYS' => [
            'caching' => [
                'cacheConfigurations' => [
                    'nr_passkeys_be_nonce'     => ['backend' => NullBackend::class],
                    'nr_passkeys_be_ratelimit' => ['backend' => NullBackend::class],
                ],
            ],
        ],
    ];

    private CredentialRepository $repository;

    protected function setUp(): void
    {
        parent::setUp();
        $this->importCSVDataSet(__DIR__ . '/../../Fixtures/be_users.csv');
        $this->repository = $this->get(CredentialRepository::class);
    }

    #[Test]
    public function theOnlyPasskeyWithUserVerificationStaysWhileOthersCannotPassTheChallenge(): void
    {
        $verifying    = $this->store(1, 'verifying', true);
        $notVerifying = $this->store(1, 'not-verifying', false);

        self::assertSame(
            CredentialRemovalResult::NoUserVerifyingKeyLeft,
            $this->repository->removeOwnedWithResult($verifying, 1, true, true),
        );
        self::assertSame(2, $this->repository->countByBeUser(1));

        self::assertSame(
            CredentialRemovalResult::Removed,
            $this->repository->removeOwnedWithResult($notVerifying, 1, true, true),
        );
        self::assertSame(1, $this->repository->countByBeUser(1));
    }

    #[Test]
    public function aPasskeyThatCannotPassTheChallengeCanBeRemovedWhenNoOtherCanEither(): void
    {
        $first = $this->store(1, 'first-not-verifying', false);
        $this->store(1, 'second-not-verifying', false);

        self::assertSame(
            CredentialRemovalResult::Removed,
            $this->repository->removeOwnedWithResult($first, 1, true, true),
        );
        self::assertSame(1, $this->repository->countByBeUser(1));
    }

    #[Test]
    public function aPasskeyWithAnUnknownFlagCountsAsAbleToPass(): void
    {
        $verifying = $this->store(1, 'verifying', true);
        $this->store(1, 'unknown', null);

        self::assertSame(
            CredentialRemovalResult::Removed,
            $this->repository->removeOwnedWithResult($verifying, 1, true, true),
        );
    }

    #[Test]
    public function theLastPasskeyStaysWhateverItsFlag(): void
    {
        $only = $this->store(1, 'only', false);

        self::assertSame(
            CredentialRemovalResult::LastKey,
            $this->repository->removeOwnedWithResult($only, 1, true, true),
        );
        self::assertSame(1, $this->repository->countByBeUser(1));
    }

    #[Test]
    public function removalWithoutTheRuleKeepsOnlyThePresentRule(): void
    {
        $verifying = $this->store(1, 'verifying', true);
        $this->store(1, 'not-verifying', false);

        self::assertSame(
            CredentialRemovalResult::Removed,
            $this->repository->removeOwnedWithResult($verifying, 1, true),
        );
    }

    #[Test]
    public function revokedDeletedAndForeignPasskeysDoNotCountAsAbleToPass(): void
    {
        $verifying = $this->store(1, 'verifying', true);
        $this->store(1, 'not-verifying', false);
        $revoked = $this->store(1, 'revoked', true);
        $deleted = $this->store(1, 'deleted', true);
        $this->store(2, 'foreign', true);
        $this->repository->revoke($revoked, 2);
        $this->repository->delete($deleted);

        self::assertSame(
            CredentialRemovalResult::NoUserVerifyingKeyLeft,
            $this->repository->removeOwnedWithResult($verifying, 1, true, true),
        );
    }

    #[Test]
    public function aPasskeyThatIsNotThereIsNotFoundWhateverTheRule(): void
    {
        $this->store(1, 'verifying', true);
        $this->store(1, 'not-verifying', false);

        self::assertSame(
            CredentialRemovalResult::NotFound,
            $this->repository->removeOwnedWithResult(999, 1, true, true),
        );
    }

    private function store(int $beUser, string $id, ?bool $userVerified): int
    {
        return $this->repository->save(
            new Credential(
                beUser: $beUser,
                credentialId: 'credential-' . $id,
                publicKeyCose: 'cose-' . $id,
                userHandle: 'handle-' . $id,
                transports: '[]',
                label: $id,
                userVerification: UserVerificationState::fromValue($userVerified),
            ),
        );
    }
}
