<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);
use Netresearch\NrPasskeysBe\Middleware\MfaSetupEmailConfirmation;
use Netresearch\NrPasskeysBe\Middleware\PasskeyLoginCompletion;
use Netresearch\NrPasskeysBe\Middleware\PasskeySetupInterstitial;
use Netresearch\NrPasskeysBe\Middleware\PublicRouteResolver;
use Netresearch\NrPasskeysBe\Middleware\RelatedOriginsDocument;

$coreAuthentication = 'typo3/cms-backend/authentication';

// The two middlewares that answer with a page of their own run behind the core
// middlewares, so these pages carry the security headers of the backend. They
// have no "before" anchor: TYPO3 declares no order between the middlewares for
// the headers, the Sudo Mode and the site, and such an anchor pulls some of
// them in front of the headers.
$behindTheCoreMiddlewares = [
    'after' => [
        $coreAuthentication,
        'typo3/cms-backend/csp-headers',
        'typo3/cms-backend/response-headers',
        'typo3/cms-backend/site-resolver',
        // Only TYPO3 14 has the page context.
        'typo3/cms-backend/page-context',
        'typo3/cms-core/response-propagation',
    ],
];

return [
    'frontend' => [
        // Answers /.well-known/webauthn on the rpId host (WebAuthn related
        // origin requests) before any site or page handling. Both anchors are
        // needed: TYPO3 declares no order between its site resolver and its eID
        // handler, and an anchor at only one can pull it in front of the other.
        'netresearch/nr-passkeys-be/related-origins-document' => [
            'target' => RelatedOriginsDocument::class,
            'after'  => ['typo3/cms-core/normalized-params-attribute'],
            'before' => ['typo3/cms-frontend/site', 'typo3/cms-frontend/eid'],
        ],
    ],
    'backend' => [
        'netresearch/nr-passkeys-be/public-route-resolver' => [
            'target' => PublicRouteResolver::class,
            'after'  => ['typo3/cms-backend/backend-routing'],
            'before' => [$coreAuthentication],
        ],
        // Wraps the core authentication: writes the markers of a passkey login
        // into the session the core creates for a fresh browser session.
        'netresearch/nr-passkeys-be/passkey-login-completion' => [
            'target' => PasskeyLoginCompletion::class,
            'after'  => ['typo3/cms-backend/backend-routing', 'netresearch/nr-passkeys-be/public-route-resolver'],
            'before' => [$coreAuthentication],
        ],
        // Holds back every request that adds a second factor until the emailed
        // code of the account has been entered (option mfaSetupEmailConfirmation).
        'netresearch/nr-passkeys-be/mfa-setup-email-confirmation' => ['target' => MfaSetupEmailConfirmation::class, ...$behindTheCoreMiddlewares],
        'netresearch/nr-passkeys-be/passkey-setup-interstitial'   => ['target' => PasskeySetupInterstitial::class, ...$behindTheCoreMiddlewares],
    ],
];
