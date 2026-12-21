<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Controller;

use Netresearch\NrPasskeysBe\Domain\Dto\AuthenticatedUser;
use Netresearch\NrPasskeysBe\Service\EmailConfirmationException;
use Netresearch\NrPasskeysBe\Service\EmailConfirmationMessages;
use Netresearch\NrPasskeysBe\Service\EmailConfirmationService;
use Netresearch\NrPasskeysBe\Utility\TypeCastTrait;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use TYPO3\CMS\Core\Authentication\BackendUserAuthentication;
use TYPO3\CMS\Core\Http\JsonResponse;

use function is_string;

/**
 * Sends and checks the emailed code for the passkey dialog in the user settings.
 *
 * POST /passkeys/manage/email-code
 * Body: { "step": "send" } or { "step": "verify", "code": "123456" }
 */
final readonly class EmailConfirmationController
{
    use BackendUserTrait;
    use JsonBodyTrait;
    use TypeCastTrait;

    public function __construct(
        private EmailConfirmationService $confirmation,
        private EmailConfirmationMessages $messages,
    ) {}

    public function codeAction(ServerRequestInterface $request): ResponseInterface
    {
        $user = $GLOBALS['BE_USER'] ?? null;

        if (!$user instanceof BackendUserAuthentication || !$this->getAuthenticatedUser() instanceof AuthenticatedUser) {
            return new JsonResponse(['error' => 'Not authenticated'], 401);
        }

        if ($this->isSwitchUserMode() || !$this->confirmation->isRequired()) {
            return new JsonResponse(['error' => 'Email confirmation is not available.'], 400);
        }

        $body = $this->getJsonBody($request);
        $step = $body['step'] ?? null;
        $code = $body['code'] ?? '';

        return $this->runStep($user, $step, $code);
    }

    private function runStep(BackendUserAuthentication $user, mixed $step, mixed $code): ResponseInterface
    {
        try {
            if ($step === 'send') {
                $this->confirmation->sendCode($user);
            } elseif ($step === 'verify') {
                $this->confirmation->verifyCode($user, is_string($code) ? $code : '');
            } else {
                return new JsonResponse(['error' => 'Invalid request body'], 400);
            }

            return new JsonResponse(['status' => $step === 'send' ? 'sent' : 'ok']);
        } catch (EmailConfirmationException $error) {
            return new JsonResponse(
                [
                    'error'       => $this->messages->forFailure($error->failure, $error->waitSeconds),
                    'failure'     => $error->failure->value,
                    'waitSeconds' => $error->waitSeconds,
                    'codePending' => $this->confirmation->hasPendingCode($user),
                ],
                $error->failure->hasWait() ? 429 : 422,
            );
        }
    }
}
