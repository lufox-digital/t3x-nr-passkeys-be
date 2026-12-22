<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Utility;

/**
 * The passkey management panel for a page outside the user settings.
 *
 * The MFA provider shows the panel, but the authentication layer does not
 * depend on the user settings (Tests/Architecture/ArchitectureTest.php), so it
 * asks for this interface.
 *
 * @internal
 */
interface PasskeyPanelInterface
{
    /**
     * The panel of the current backend user for the edit page of the MFA
     * provider "Passkey". The core puts it below the h1 of the page and inside
     * its own form.
     */
    public function renderForMfaPage(): string;
}
