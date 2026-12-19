import { CDPSession, Page } from '@playwright/test';
import { test, expect, ADMIN_PASS } from './fixtures';

/**
 * A passkey as the MFA provider "Passkey" on the core MFA pages.
 *
 * e2e_passkey_mfa_setup (Tests/Fixtures/e2e-admin.sql) must set up MFA
 * (user TSconfig auth.mfa.required = 1) and has no provider yet. The core
 * setup page has to offer the passkey beside TOTP; setting it up registers a
 * passkey through the core form, a later password login asks for that
 * passkey as the second factor, and a passkey login is let through without
 * a second prompt.
 *
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

const MFA_USER = 'e2e_passkey_mfa_setup';
const MODULE_USER = 'e2e_passkey_mfa_module';

// Documentation images are regenerated only when SCREENSHOT_DIR is set explicitly.
const SCREENSHOT_DIR = process.env.SCREENSHOT_DIR || '.Build/screenshots';

test.describe.configure({ mode: 'serial' });

async function addAuthenticator(page: Page): Promise<{ cdp: CDPSession; authenticatorId: string }> {
    const cdp = await page.context().newCDPSession(page);
    await cdp.send('WebAuthn.enable');
    const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
        options: {
            protocol: 'ctap2',
            transport: 'internal',
            hasResidentKey: true,
            hasUserVerification: true,
            isUserVerified: true,
            automaticPresenceSimulation: false,
        },
    });
    return { cdp, authenticatorId };
}

/** Presence stays off on the login page, where conditional UI would sign in on its own. */
async function presence(cdp: CDPSession, authenticatorId: string, enabled: boolean): Promise<void> {
    await cdp.send('WebAuthn.setAutomaticPresenceSimulation', { authenticatorId, enabled });
}

async function passwordLogin(page: Page, username: string = MFA_USER): Promise<void> {
    await page.goto('/typo3/login');
    await page.locator('input[name="username"]').fill(username);
    await page.locator('input[name="p_field"]').fill(ADMIN_PASS);
    await page.locator('#t3-login-submit').click();
    await page.waitForLoadState('networkidle');
}

test('passkey is offered, set up and asked for as the second factor', async ({ page }) => {
    const { cdp, authenticatorId } = await addAuthenticator(page);
    await presence(cdp, authenticatorId, false);

    // The core sends a user who must set up MFA to the provider selection.
    await passwordLogin(page);
    expect(new URL(page.url()).pathname).toContain('/setup/mfa');
    const passkeyLink = page.locator('a[href*="identifier=passkey"]');
    await expect(passkeyLink).toBeVisible();
    await expect(page.locator('a[href*="identifier=totp"]')).toBeVisible();
    await page.screenshot({ path: `${SCREENSHOT_DIR}/Mfa/MfaSelectionWithPasskey.png` });

    // Setting it up: the provider renders the ceremony into the core form.
    await passkeyLink.click();
    await expect(page.locator('[data-nr-passkey-mfa="setup"]')).toBeAttached();
    await page.locator('input[name="nrPasskeyLabel"]').fill('E2E MFA key');
    await page.screenshot({ path: `${SCREENSHOT_DIR}/Mfa/MfaSetupPasskey.png` });
    await presence(cdp, authenticatorId, true);
    await page.locator('#mfaSetupController button[type="submit"]').click();
    await expect(page.locator('#typo3-contentIframe')).toBeAttached({ timeout: 15000 });

    const { credentials } = await cdp.send('WebAuthn.getCredentials', { authenticatorId });
    expect(credentials).toHaveLength(1);

    // A password login now asks for the passkey.
    await page.context().clearCookies();
    await presence(cdp, authenticatorId, false);
    await passwordLogin(page);
    expect(new URL(page.url()).pathname).toContain('/auth/mfa');
    await expect(page.locator('[data-nr-passkey-mfa="auth"]')).toBeAttached();
    await presence(cdp, authenticatorId, true);
    await page.locator('#mfaController button[type="submit"]').click();
    await expect(page.locator('#typo3-contentIframe')).toBeAttached({ timeout: 15000 });

    // A passkey login is the second factor itself: no MFA page in between.
    await page.context().clearCookies();
    const visited: string[] = [];
    page.on('framenavigated', (frame) => {
        if (frame === page.mainFrame()) {
            visited.push(new URL(frame.url()).pathname);
        }
    });
    await page.goto('/typo3/login');
    // With presence on, the conditional (autofill) ceremony may sign in on its
    // own; otherwise the passkey button does.
    const backend = page.locator('#typo3-contentIframe');
    const passkeyButton = page.locator('#passkey-login-btn');
    await expect(backend.or(passkeyButton)).toBeAttached({ timeout: 15000 });
    const signedIn = await backend.waitFor({ state: 'attached', timeout: 5000 }).then(() => true, () => false);
    if (!signedIn) {
        await page.locator('input[name="username"]').fill(MFA_USER);
        // The conditional ceremony can still sign in while the button is
        // clicked; the page then navigates away under the click.
        await passkeyButton.click({ noWaitAfter: true }).catch(() => undefined);
    }
    await expect(backend).toBeAttached({ timeout: 15000 });
    expect(visited.filter((path) => path.includes('/mfa'))).toEqual([]);

    await cdp.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId });
});

test('passkey is chosen in the MFA module, confirmed again and asked for', async ({ page }) => {
    const { cdp, authenticatorId } = await addAuthenticator(page);
    await presence(cdp, authenticatorId, false);

    // Without required MFA the password login goes straight to the backend.
    await passwordLogin(page, MODULE_USER);
    await expect(page.locator('#typo3-contentIframe')).toBeAttached({ timeout: 15000 });

    // The user settings link to the MFA module, which opens in the content
    // frame. It is a sudo mode route: the password confirms it.
    await page.goto('/typo3/module/user/setup');
    const frame = page.frameLocator('#typo3-contentIframe');
    const mfaLink = frame.locator('a.btn[href*="/mfa"]');
    await frame.getByRole('tab', { name: /security/i }).click();
    await mfaLink.click();
    // The core opens its sudo mode dialog in the top window.
    const sudoPassword = page.getByRole('dialog').getByLabel('Password');
    const card = frame.locator('#passkey-provider');
    // The card is in the content frame and the dialog in the top window, so
    // one locator cannot wait for both.
    await expect
        .poll(async () => (await card.isVisible()) || (await sudoPassword.isVisible()), { timeout: 15000 })
        .toBe(true);
    if (await sudoPassword.isVisible()) {
        await sudoPassword.fill(ADMIN_PASS);
        await page.getByRole('dialog').getByRole('button', { name: 'Verify', exact: true }).click();
    }
    await expect(card).toBeVisible({ timeout: 15000 });

    // A user without a passkey registers the first one. The save button sits in
    // the DocHeader, outside the form it submits.
    const save = frame.locator('button[form="mfaConfigurationController"]');
    await card.locator('a[href*="action=setup"]').click();
    await expect(frame.locator('[data-nr-passkey-mfa="setup"]')).toBeAttached();
    await frame.locator('input[name="nrPasskeyLabel"]').fill('E2E MFA module key');
    await presence(cdp, authenticatorId, true);
    await save.click();
    await expect(card.locator('.badge-success')).toBeVisible({ timeout: 15000 });
    await presence(cdp, authenticatorId, false);
    expect((await cdp.send('WebAuthn.getCredentials', { authenticatorId })).credentials).toHaveLength(1);

    // Deactivating keeps the passkey.
    await card.locator('a[href*="action=deactivate"]').click();
    await expect(card.locator('a[href*="action=setup"]')).toBeVisible({ timeout: 15000 });
    await expect(card.locator('.badge-success')).toHaveCount(0);

    // Choosing it again confirms the existing passkey instead of creating one.
    await card.locator('a[href*="action=setup"]').click();
    await expect(frame.locator('[data-nr-passkey-mfa="confirm"]')).toBeAttached();
    await expect(frame.locator('input[name="nrPasskeyLabel"]')).toHaveCount(0);
    await presence(cdp, authenticatorId, true);
    await save.click();
    await expect(card.locator('.badge-success')).toBeVisible({ timeout: 15000 });
    expect((await cdp.send('WebAuthn.getCredentials', { authenticatorId })).credentials).toHaveLength(1);

    // A password login now asks for the passkey.
    await page.context().clearCookies();
    await presence(cdp, authenticatorId, false);
    await passwordLogin(page, MODULE_USER);
    expect(new URL(page.url()).pathname).toContain('/auth/mfa');
    await expect(page.locator('[data-nr-passkey-mfa="auth"]')).toBeAttached();
    await presence(cdp, authenticatorId, true);
    await page.locator('#mfaController button[type="submit"]').click();
    await expect(page.locator('#typo3-contentIframe')).toBeAttached({ timeout: 15000 });

    await cdp.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId });
});
