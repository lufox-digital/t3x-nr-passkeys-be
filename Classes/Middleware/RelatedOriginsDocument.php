<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Middleware;

use Netresearch\NrPasskeysBe\Service\ExtensionConfigurationService;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;
use TYPO3\CMS\Core\Http\JsonResponse;
use TYPO3\CMS\Core\Http\Response;

use function in_array;

/**
 * Serves /.well-known/webauthn for WebAuthn related origin requests.
 *
 * A browser that is asked to use the rpId on another origin fetches this
 * document from the rpId host and allows the ceremony only when the origin
 * is listed. The document is public and contains nothing but the configured
 * related origins; it is only served when at least one is configured.
 *
 * @see https://w3c.github.io/webauthn/#sctn-related-origins
 */
final readonly class RelatedOriginsDocument implements MiddlewareInterface
{
    public const PATH = '/.well-known/webauthn';

    public function __construct(private ExtensionConfigurationService $configService) {}

    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        if ($request
            ->getUri()
            ->getPath() !== self::PATH) {
            return $handler->handle($request);
        }

        // Invalid entries are left out here and shown to administrators in
        // the passkey admin module; this public endpoint does not log them.
        $origins = $this->configService
            ->getConfiguration()
            ->getRelatedOriginsList();

        if ($origins === []) {
            return $handler->handle($request);
        }

        if (!in_array($request->getMethod(), ['GET', 'HEAD'], true)) {
            return (new Response(null, 405))->withHeader('Allow', 'GET, HEAD');
        }

        return (new JsonResponse(['origins' => $origins]))->withHeader('Cache-Control', 'public, max-age=300');
    }
}
