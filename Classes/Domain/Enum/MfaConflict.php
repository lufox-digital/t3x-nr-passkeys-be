<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Domain\Enum;

/**
 * A combination of MFA settings and passkey enforcement that the MFA view of
 * the admin module reports, with the label keys of its title and effect.
 */
enum MfaConflict: string
{
    /**
     * Identifier of the extension's MFA provider (PasskeyMfaProvider::IDENTIFIER).
     * Repeated here because the domain layer must not depend on Authentication.
     */
    public const PASSKEY_PROVIDER = 'passkey';

    /**
     * The provider "passkey" is not allowed for the user (disabled by TSconfig
     * or missing from the mfa_providers of the user's groups), while MFA is
     * required for the user or the MFA step asks first for the passkey.
     */
    case PasskeyNotAllowed = 'passkeyNotAllowed';

    /**
     * MFA is required and passkeys are enforced, but the MFA setup recommends
     * another provider to a user without an active provider.
     */
    case RecommendedProviderNotPasskey = 'recommendedProviderNotPasskey';

    /**
     * The user has a locked MFA provider, so a passkey login is not credited.
     */
    case LockedProvider = 'lockedProvider';

    /**
     * skipMfaOnPasskeyAuth is off while MFA is required for passkey users.
     */
    case PasskeyLoginNotCredited = 'passkeyLoginNotCredited';

    /**
     * skipMfaOnPasskeyAuth is on, but userVerification is not "required", so a
     * passkey login counts as second factor only when the authenticator
     * verified the user, while MFA is required for passkey users.
     */
    case PasskeyLoginNeedsUserVerification = 'passkeyLoginNeedsUserVerification';

    /**
     * A setting the module would change has a runtime value other than the
     * value stored in settings.php.
     */
    case RuntimeOverride = 'runtimeOverride';

    /**
     * The email confirmation of the MFA setup is on, but the user has no active
     * MFA provider and no valid email address, so the code cannot be sent and
     * the setup cannot be completed.
     */
    case EmailConfirmationWithoutAddress = 'emailConfirmationWithoutAddress';

    /**
     * The provider the MFA step asks the user for first is not offered to the
     * user (not in the mfa_providers of the user's groups, or disabled by
     * TSconfig auth.mfa.disableProviders). The core refuses it before it
     * renders any alternative, so the user cannot complete the MFA step after a
     * password login. The passkey is
     * left to PasskeyNotAllowed.
     */
    case ActiveProviderNotOffered = 'activeProviderNotOffered';

    public function titleLabelKey(): string
    {
        return 'mfaDiagnosis.conflict.' . $this->value . '.title';
    }

    public function effectLabelKey(): string
    {
        return 'mfaDiagnosis.conflict.' . $this->value . '.effect';
    }
}
