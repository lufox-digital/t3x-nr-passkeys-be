<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Tests\Unit\Middleware;

use Netresearch\NrPasskeysBe\Middleware\RelatedOriginsDocument;
use Netresearch\NrPasskeysBe\Service\ExtensionConfigurationService;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;
use TYPO3\CMS\Core\Configuration\ExtensionConfiguration;
use TYPO3\CMS\Core\Http\Response;
use TYPO3\CMS\Core\Http\ServerRequest;

use function json_decode;

#[CoversClass(RelatedOriginsDocument::class)]
final class RelatedOriginsDocumentTest extends TestCase
{
    private function createSubject(string $relatedOrigins): RelatedOriginsDocument
    {
        $typo3ExtConfig = $this->createMock(ExtensionConfiguration::class);
        $typo3ExtConfig
            ->method('get')
            ->with('nr_passkeys_be')
            ->willReturn(
                ['rpId' => 'example.com', 'origin' => 'https://example.com', 'relatedOrigins' => $relatedOrigins],
            );

        return new RelatedOriginsDocument(new ExtensionConfigurationService($typo3ExtConfig));
    }

    private function nextHandler(): RequestHandlerInterface
    {
        return new class implements RequestHandlerInterface {
            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                return new Response(null, 202);
            }
        };
    }

    #[Test]
    public function servesTheRelatedOriginsOnGet(): void
    {
        $response = $this
            ->createSubject(' https://example.org , HTTPS://www.Example.net:443,https://example.org')
            ->process(
                new ServerRequest('https://example.com/.well-known/webauthn', 'GET'),
                $this->nextHandler(),
            );

        self::assertSame(200, $response->getStatusCode());
        self::assertStringStartsWith('application/json', $response->getHeaderLine('Content-Type'));
        self::assertSame(
            ['origins' => ['https://example.org', 'https://www.example.net']],
            json_decode((string) $response->getBody(), true),
        );
    }

    #[Test]
    public function answersHead(): void
    {
        $response = $this
            ->createSubject('https://example.org')
            ->process(
                new ServerRequest('https://example.com/.well-known/webauthn', 'HEAD'),
                $this->nextHandler(),
            );

        self::assertSame(200, $response->getStatusCode());
    }

    #[Test]
    public function refusesOtherMethods(): void
    {
        $response = $this
            ->createSubject('https://example.org')
            ->process(
                new ServerRequest('https://example.com/.well-known/webauthn', 'POST'),
                $this->nextHandler(),
            );

        self::assertSame(405, $response->getStatusCode());
        self::assertSame('GET, HEAD', $response->getHeaderLine('Allow'));
    }

    #[Test]
    public function passesThroughWhenNoRelatedOriginIsConfigured(): void
    {
        $response = $this
            ->createSubject('')
            ->process(
                new ServerRequest('https://example.com/.well-known/webauthn', 'GET'),
                $this->nextHandler(),
            );

        self::assertSame(202, $response->getStatusCode());
    }

    #[Test]
    public function passesThroughOtherPaths(): void
    {
        $subject = $this->createSubject('https://example.org');

        foreach (['/', '/.well-known/webauthn/', '/.well-known/webauthn.json', '/typo3/.well-known/webauthn'] as $path) {
            $response = $subject->process(new ServerRequest('https://example.com' . $path, 'GET'), $this->nextHandler());
            self::assertSame(202, $response->getStatusCode(), $path);
        }
    }

    #[Test]
    public function leavesOutInvalidEntries(): void
    {
        $response = $this
            ->createSubject('example.net,https://example.org/path,https://example.org')
            ->process(
                new ServerRequest('https://example.com/.well-known/webauthn', 'GET'),
                $this->nextHandler(),
            );

        self::assertSame(['origins' => ['https://example.org']], json_decode((string) $response->getBody(), true));
    }

    #[Test]
    public function passesThroughWhenOnlyInvalidEntriesAreConfigured(): void
    {
        $response = $this
            ->createSubject('example.net,https://*.example.org')
            ->process(
                new ServerRequest('https://example.com/.well-known/webauthn', 'GET'),
                $this->nextHandler(),
            );

        self::assertSame(202, $response->getStatusCode());
    }
}
