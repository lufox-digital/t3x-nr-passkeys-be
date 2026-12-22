<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Tests\Unit\Controller;

use Netresearch\NrPasskeysBe\Controller\SudoModeController;
use Netresearch\NrPasskeysBe\Domain\Dto\AssertionOptions;
use Netresearch\NrPasskeysBe\Domain\Dto\VerifiedAssertion;
use Netresearch\NrPasskeysBe\Domain\Enum\AssertionPurpose;
use Netresearch\NrPasskeysBe\Domain\Model\Credential;
use Netresearch\NrPasskeysBe\Service\CredentialRepository;
use Netresearch\NrPasskeysBe\Service\RateLimiterService;
use Netresearch\NrPasskeysBe\Service\SudoModeTokenService;
use Netresearch\NrPasskeysBe\Service\SudoModeTotpService;
use Netresearch\NrPasskeysBe\Service\WebAuthnService;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Message\StreamInterface;
use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;
use RuntimeException;
use TYPO3\CMS\Core\Authentication\BackendUserAuthentication;
use TYPO3\CMS\Core\Http\JsonResponse;
use TYPO3\CMS\Core\Session\UserSession;
use Webauthn\CredentialRecord;
use Webauthn\PublicKeyCredentialRequestOptions;

use function json_decode;
use function json_encode;
use function random_bytes;

#[CoversClass(SudoModeController::class)]
final class SudoModeControllerTest extends TestCase
{
    private WebAuthnService&MockObject $webAuthnService;

    private CredentialRepository&MockObject $credentialRepository;

    private RateLimiterService&MockObject $rateLimiter;

    private SudoModeTokenService&MockObject $tokenService;

    private SudoModeTotpService&MockObject $totpService;

    private SudoModeController $subject;

    protected function setUp(): void
    {
        parent::setUp();
        $this->webAuthnService      = $this->createMock(WebAuthnService::class);
        $this->credentialRepository = $this->createMock(CredentialRepository::class);
        $this->rateLimiter          = $this->createMock(RateLimiterService::class);
        $this->tokenService         = $this->createMock(SudoModeTokenService::class);
        $this->totpService          = $this->createMock(SudoModeTotpService::class);
        $this->subject              = new SudoModeController(
            $this->webAuthnService,
            $this->credentialRepository,
            $this->rateLimiter,
            $this->tokenService,
            $this->totpService,
            new NullLogger(),
        );

        $backendUser       = $this->createMock(BackendUserAuthentication::class);
        $backendUser->user = ['uid' => 7, 'username' => 'editor', 'realName' => ''];
        $backendUser
            ->method('isAdmin')
            ->willReturn(false);
        $session = $this->createMock(UserSession::class);
        $session
            ->method('getIdentifier')
            ->willReturn('session-a');
        $backendUser
            ->method('getSession')
            ->willReturn($session);
        $GLOBALS['BE_USER'] = $backendUser;
    }

    protected function tearDown(): void
    {
        unset($GLOBALS['BE_USER']);
        parent::tearDown();
    }

    /**
     * @param array<string, mixed> $data
     */
    private function request(array $data): ServerRequestInterface
    {
        $request = $this->createMock(ServerRequestInterface::class);
        $request
            ->method('getParsedBody')
            ->willReturn($data);
        $stream = $this->createMock(StreamInterface::class);
        $stream
            ->method('__toString')
            ->willReturn(json_encode($data, JSON_THROW_ON_ERROR));
        $request
            ->method('getBody')
            ->willReturn($stream);

        return $request;
    }

    /**
     * @return array<string, mixed>
     */
    private function json(JsonResponse $response): array
    {
        /** @var array<string, mixed> */
        return json_decode((string) $response->getBody(), true, 512, JSON_THROW_ON_ERROR);
    }

    #[Test]
    public function withoutAPasskeyNothingIsOffered(): void
    {
        $this->credentialRepository
            ->expects(self::once())
            ->method('countByBeUser')
            ->with(7)
            ->willReturn(0);
        $this->webAuthnService
            ->expects(self::never())
            ->method('createAssertionOptions');

        $response = $this->subject->optionsAction($this->request([]));

        self::assertSame(200, $response->getStatusCode());
        self::assertSame(['available' => false, 'totp' => false], $this->json($response));
    }

    #[Test]
    public function aCoreWithoutTheVerifyEventGetsNoButton(): void
    {
        // TYPO3 12.4.0 to 12.4.31 and 13.4.0 to 13.4.12 do not dispatch
        // SudoModeVerifyEvent, so nothing would accept the token.
        $subject = new SudoModeController(
            $this->webAuthnService,
            $this->credentialRepository,
            $this->rateLimiter,
            $this->tokenService,
            $this->totpService,
            new NullLogger(),
            'TYPO3\CMS\Backend\Security\SudoMode\Event\NotInThisCore',
        );
        $this->credentialRepository
            ->method('countByBeUser')
            ->willReturn(1);
        $this->webAuthnService
            ->expects(self::never())
            ->method('createAssertionOptions');

        $response = $subject->optionsAction($this->request([]));

        self::assertSame(200, $response->getStatusCode());
        self::assertSame(['available' => false, 'totp' => false], $this->json($response));
    }

    #[Test]
    public function aSwitchedUserGetsNoButtonAndNoToken(): void
    {
        $backendUser = $GLOBALS['BE_USER'];
        self::assertInstanceOf(MockObject::class, $backendUser);
        $backendUser
            ->method('getOriginalUserIdWhenInSwitchUserMode')
            ->willReturn(1);
        $this->credentialRepository
            ->method('countByBeUser')
            ->willReturn(1);
        $this->webAuthnService
            ->expects(self::never())
            ->method('createAssertionOptions');
        $this->webAuthnService
            ->expects(self::never())
            ->method('verifyAssertionResponse');
        $this->tokenService
            ->expects(self::never())
            ->method('issue');

        self::assertSame(
            ['available' => false, 'totp' => false],
            $this->json($this->subject->optionsAction($this->request([]))),
        );
        self::assertSame(
            403,
            $this->subject
                ->verifyAction(
                    $this->request(['claim' => 'claim-1', 'challengeToken' => 'ct', 'credential' => ['id' => 'x']]),
                )
                ->getStatusCode(),
        );
    }

    #[Test]
    public function theOptionsAreForTheLoggedInUserOnly(): void
    {
        $this->credentialRepository
            ->method('countByBeUser')
            ->willReturn(1);
        $options = PublicKeyCredentialRequestOptions::create(challenge: random_bytes(32), rpId: 'example.com');
        $this->webAuthnService
            ->expects(self::once())
            ->method('createAssertionOptions')
            ->with(
                'editor',
                7,
                AssertionPurpose::SudoMode,
            )
            ->willReturn(new AssertionOptions(options: $options, challengeToken: 'ct'));
        $this->webAuthnService
            ->method('serializeRequestOptions')
            ->willReturn('{"challenge":"abc"}');

        $data = $this->json($this->subject->optionsAction($this->request(['username' => 'admin'])));

        self::assertTrue($data['available']);
        self::assertSame('ct', $data['challengeToken']);
    }

    #[Test]
    public function withoutABackendUserTheAnswerIs401(): void
    {
        unset($GLOBALS['BE_USER']);

        self::assertSame(401, $this->subject
            ->optionsAction($this->request([]))
            ->getStatusCode());
        self::assertSame(401, $this->subject
            ->verifyAction($this->request([]))
            ->getStatusCode());
    }

    private function verifiedAssertion(bool $userVerified): VerifiedAssertion
    {
        return new VerifiedAssertion(new Credential(beUser: 7), $this->createStub(CredentialRecord::class), $userVerified);
    }

    #[Test]
    public function anAssertionWithoutUserVerificationYieldsNoToken(): void
    {
        // A key that is merely plugged in proves possession, not the person.
        $this->webAuthnService
            ->method('verifyAssertionResponse')
            ->willReturn($this->verifiedAssertion(false));
        $this->tokenService
            ->expects(self::never())
            ->method('issue');

        $response = $this->subject->verifyAction(
            $this->request(['claim' => 'claim-1', 'challengeToken' => 'ct', 'credential' => ['id' => 'x']]),
        );

        self::assertSame(403, $response->getStatusCode());
    }

    #[Test]
    public function aVerifiedAssertionYieldsATokenForThatClaim(): void
    {
        $this->webAuthnService
            ->expects(self::once())
            ->method('verifyAssertionResponse')
            ->with(
                '{"id":"x"}',
                'ct',
                7,
                AssertionPurpose::SudoMode,
            )
            ->willReturn($this->verifiedAssertion(true));
        $this->tokenService
            ->expects(self::once())
            ->method('issue')
            ->with(7, 'session-a', 'claim-1')
            ->willReturn(
                'nrpk-sudo:token',
            );

        $response = $this->subject->verifyAction(
            $this->request(['claim' => 'claim-1', 'challengeToken' => 'ct', 'credential' => ['id' => 'x']]),
        );

        self::assertSame(200, $response->getStatusCode());
        self::assertSame(['token' => 'nrpk-sudo:token'], $this->json($response));
    }

    #[Test]
    public function aFailedAssertionYieldsNoToken(): void
    {
        $this->webAuthnService
            ->method('verifyAssertionResponse')
            ->willThrowException(new RuntimeException('nope'));
        $this->tokenService
            ->expects(self::never())
            ->method('issue');

        $response = $this->subject->verifyAction(
            $this->request(['claim' => 'claim-1', 'challengeToken' => 'ct', 'credential' => ['id' => 'x']]),
        );

        self::assertSame(403, $response->getStatusCode());
    }

    /**
     * @return iterable<string, array{array<string, mixed>}>
     */
    public static function incompleteBodies(): iterable
    {
        yield 'no claim' => [['challengeToken' => 'ct', 'credential' => ['id' => 'x']]];

        yield 'claim with odd characters' => [['claim' => 'a b/c', 'challengeToken' => 'ct', 'credential' => ['id' => 'x']]];

        yield 'claim with a line break' => [['claim' => "claim-1\n", 'challengeToken' => 'ct', 'credential' => ['id' => 'x']]];

        yield 'no challenge token' => [['claim' => 'claim-1', 'credential' => ['id' => 'x']]];

        yield 'credential not an object' => [['claim' => 'claim-1', 'challengeToken' => 'ct', 'credential' => 'x']];
    }

    /**
     * @param array<string, mixed> $body
     */
    #[Test]
    #[DataProvider('incompleteBodies')]
    public function anIncompleteRequestIsRejected(array $body): void
    {
        $this->webAuthnService
            ->expects(self::never())
            ->method('verifyAssertionResponse');

        self::assertSame(400, $this->subject
            ->verifyAction($this->request($body))
            ->getStatusCode());
    }

    #[Test]
    public function theRateLimitStopsVerificationBeforeTheAssertionIsChecked(): void
    {
        $this->rateLimiter
            ->method('consumeRateLimit')
            ->willThrowException(new RuntimeException('limit'));
        $this->webAuthnService
            ->expects(self::never())
            ->method('verifyAssertionResponse');

        $response = $this->subject->verifyAction(
            $this->request(['claim' => 'claim-1', 'challengeToken' => 'ct', 'credential' => ['id' => 'x']]),
        );

        self::assertSame(429, $response->getStatusCode());
    }

    #[Test]
    public function theRateLimitStopsTheOptionsBeforeAChallengeIsIssued(): void
    {
        $this->credentialRepository
            ->method('countByBeUser')
            ->willReturn(1);
        $this->rateLimiter
            ->expects(self::once())
            ->method('consumeRateLimit')
            ->with('sudo_options', '7')
            ->willThrowException(
                new RuntimeException('limit'),
            );
        $this->webAuthnService
            ->expects(self::never())
            ->method('createAssertionOptions');

        $response = $this->subject->optionsAction($this->request([]));

        self::assertSame(429, $response->getStatusCode());
    }

    #[Test]
    public function aFailureToBuildTheOptionsIsLoggedAndNotShown(): void
    {
        $logger  = $this->createMock(LoggerInterface::class);
        $subject = new SudoModeController(
            $this->webAuthnService,
            $this->credentialRepository,
            $this->rateLimiter,
            $this->tokenService,
            $this->totpService,
            $logger,
        );
        $this->credentialRepository
            ->method('countByBeUser')
            ->willReturn(1);
        $this->webAuthnService
            ->method('createAssertionOptions')
            ->willThrowException(
                new RuntimeException('secret detail'),
            );
        $logger
            ->expects(self::once())
            ->method('error')
            ->with(
                'Failed to generate sudo mode assertion options',
                ['be_user_uid' => 7, 'error' => 'secret detail'],
            );

        $response = $subject->optionsAction($this->request([]));

        self::assertSame(500, $response->getStatusCode());
        self::assertSame(['error' => 'Failed to generate options'], $this->json($response));
    }

    #[Test]
    public function aUserWithoutAPasskeyIsOfferedTheAuthenticatorApp(): void
    {
        $this->totpService
            ->method('isAvailable')
            ->with($GLOBALS['BE_USER'])
            ->willReturn(true);

        self::assertSame(
            ['available' => false, 'totp' => true],
            $this->json($this->subject->optionsAction($this->request([]))),
        );
    }

    #[Test]
    public function aUserWithAPasskeyIsOfferedTheAuthenticatorAppToo(): void
    {
        $this->credentialRepository
            ->method('countByBeUser')
            ->willReturn(1);
        $this->totpService
            ->method('isAvailable')
            ->willReturn(true);
        $options = PublicKeyCredentialRequestOptions::create(challenge: random_bytes(32), rpId: 'example.com');
        $this->webAuthnService
            ->method('createAssertionOptions')
            ->willReturn(
                new AssertionOptions(options: $options, challengeToken: 'ct'),
            );
        $this->webAuthnService
            ->method('serializeRequestOptions')
            ->willReturn('{"challenge":"abc"}');

        $data = $this->json($this->subject->optionsAction($this->request([])));

        self::assertTrue($data['available']);
        self::assertTrue($data['totp']);
    }

    #[Test]
    public function theRateLimitOfThePasskeyLeavesTheAuthenticatorAppOnOffer(): void
    {
        $this->credentialRepository
            ->method('countByBeUser')
            ->willReturn(1);
        $this->totpService
            ->method('isAvailable')
            ->willReturn(true);
        $this->rateLimiter
            ->method('consumeRateLimit')
            ->willThrowException(new RuntimeException('limit'));

        $response = $this->subject->optionsAction($this->request([]));

        self::assertSame(200, $response->getStatusCode());
        self::assertSame(['available' => false, 'totp' => true], $this->json($response));
    }

    #[Test]
    public function aFailureOfThePasskeyLeavesTheAuthenticatorAppOnOffer(): void
    {
        $this->credentialRepository
            ->method('countByBeUser')
            ->willReturn(1);
        $this->totpService
            ->method('isAvailable')
            ->willReturn(true);
        $this->webAuthnService
            ->method('createAssertionOptions')
            ->willThrowException(new RuntimeException('no origin'));

        $response = $this->subject->optionsAction($this->request([]));

        self::assertSame(200, $response->getStatusCode());
        self::assertSame(['available' => false, 'totp' => true], $this->json($response));
    }

    #[Test]
    public function aCorrectCodeYieldsATokenForThatClaim(): void
    {
        $this->totpService
            ->method('isAvailable')
            ->willReturn(true);
        $this->totpService
            ->expects(self::once())
            ->method('verify')
            ->with(
                self::isInstanceOf(ServerRequestInterface::class),
                $GLOBALS['BE_USER'],
                '123456',
            )
            ->willReturn(true);
        $this->tokenService
            ->expects(self::once())
            ->method('issue')
            ->with(7, 'session-a', 'claim-1')
            ->willReturn(
                'nrpk-sudo:token',
            );

        $response = $this->subject->totpAction($this->request(['claim' => 'claim-1', 'code' => '123456']));

        self::assertSame(200, $response->getStatusCode());
        self::assertSame(['token' => 'nrpk-sudo:token'], $this->json($response));
    }

    /**
     * @return iterable<string, array{bool}>
     */
    public static function availabilityAfterAWrongCode(): iterable
    {
        yield 'attempts left' => [true];

        yield 'locked by this attempt' => [false];
    }

    #[Test]
    #[DataProvider('availabilityAfterAWrongCode')]
    public function aWrongCodeYieldsNoTokenAndSaysWhetherTheAppIsLocked(bool $stillAvailable): void
    {
        $this->totpService
            ->method('isAvailable')
            ->willReturnOnConsecutiveCalls(true, $stillAvailable);
        $this->totpService
            ->method('verify')
            ->willReturn(false);
        $this->tokenService
            ->expects(self::never())
            ->method('issue');

        $response = $this->subject->totpAction($this->request(['claim' => 'claim-1', 'code' => '000000']));

        self::assertSame(403, $response->getStatusCode());
        self::assertSame(['error' => 'Verification failed', 'locked' => !$stillAvailable], $this->json($response));
    }

    #[Test]
    public function anAppThatIsNotActiveOrIsLockedIsNeverAsked(): void
    {
        $this->totpService
            ->method('isAvailable')
            ->willReturn(false);
        $this->totpService
            ->expects(self::never())
            ->method('verify');

        $response = $this->subject->totpAction($this->request(['claim' => 'claim-1', 'code' => '123456']));

        self::assertSame(403, $response->getStatusCode());
        self::assertSame(['error' => 'Verification failed', 'locked' => true], $this->json($response));
    }

    #[Test]
    public function aSwitchedUserCannotConfirmWithACode(): void
    {
        $backendUser = $GLOBALS['BE_USER'];
        self::assertInstanceOf(MockObject::class, $backendUser);
        $backendUser
            ->method('getOriginalUserIdWhenInSwitchUserMode')
            ->willReturn(1);
        $this->totpService
            ->method('isAvailable')
            ->willReturn(true);
        $this->totpService
            ->expects(self::never())
            ->method('verify');

        self::assertSame(
            ['available' => false, 'totp' => false],
            $this->json($this->subject->optionsAction($this->request([]))),
        );
        self::assertSame(
            403,
            $this->subject
                ->totpAction($this->request(['claim' => 'claim-1', 'code' => '123456']))
                ->getStatusCode(),
        );
    }

    /**
     * @return iterable<string, array{array<string, mixed>}>
     */
    public static function incompleteCodeBodies(): iterable
    {
        yield 'no claim' => [['code' => '123456']];

        yield 'claim with odd characters' => [['claim' => 'a b/c', 'code' => '123456']];

        yield 'claim with a line break' => [['claim' => "claim-1\n", 'code' => '123456']];

        yield 'no code' => [['claim' => 'claim-1']];

        yield 'code too short' => [['claim' => 'claim-1', 'code' => '12345']];

        yield 'code with a line break' => [['claim' => 'claim-1', 'code' => "123456\n"]];

        yield 'code with letters' => [['claim' => 'claim-1', 'code' => '12345a']];

        yield 'code not a string' => [['claim' => 'claim-1', 'code' => 123456]];
    }

    /**
     * A malformed code must not use up one of the three attempts of the core.
     *
     * @param array<string, mixed> $body
     */
    #[Test]
    #[DataProvider('incompleteCodeBodies')]
    public function aMalformedCodeIsRejectedWithoutAnAttempt(array $body): void
    {
        $this->totpService
            ->method('isAvailable')
            ->willReturn(true);
        $this->totpService
            ->expects(self::never())
            ->method('verify');

        self::assertSame(400, $this->subject
            ->totpAction($this->request($body))
            ->getStatusCode());
    }

    #[Test]
    public function theRateLimitStopsACodeBeforeItIsChecked(): void
    {
        $this->totpService
            ->method('isAvailable')
            ->willReturn(true);
        $this->rateLimiter
            ->expects(self::once())
            ->method('consumeRateLimit')
            ->with('sudo_totp', '7')
            ->willThrowException(
                new RuntimeException('limit'),
            );
        $this->totpService
            ->expects(self::never())
            ->method('verify');

        self::assertSame(
            429,
            $this->subject
                ->totpAction($this->request(['claim' => 'claim-1', 'code' => '123456']))
                ->getStatusCode(),
        );
    }

    #[Test]
    public function withoutABackendUserACodeAnswers401(): void
    {
        unset($GLOBALS['BE_USER']);

        self::assertSame(
            401,
            $this->subject
                ->totpAction($this->request(['claim' => 'claim-1', 'code' => '123456']))
                ->getStatusCode(),
        );
    }
}
