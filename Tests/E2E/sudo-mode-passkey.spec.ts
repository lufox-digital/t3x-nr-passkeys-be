import { Locator, Page } from '@playwright/test';
import { test, expect, loginAsAdmin, ADMIN_PASS } from './fixtures';

/**
 * Confirms TYPO3's sudo mode dialog with a passkey instead of the password.
 *
 * The test goes through the user interface: a change on the passkey dashboard
 * is a sudo mode route, the core opens its dialog, the button this extension
 * adds runs the ceremony with a virtual authenticator, and the request the
 * dialog interrupted goes through. It turns red when the core renames its
 * dialog element (the button never appears) or when the core no longer asks
 * the SudoModeVerifyEvent listener (the token is checked as a password and
 * refused).
 *
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

const KEY_LABEL = 'E2E Sudo Mode Test Key';
const ENFORCEMENT_GROUP = 'E2E passkey enforcement';

async function setupVirtualAuthenticator(
    page: Page,
): Promise<{ cdp: CDPSession; authenticatorId: string }> {
    const cdp = await page.context().newCDPSession(page);
    await cdp.send('WebAuthn.enable');
    const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
        options: {
            protocol: 'ctap2',
            transport: 'internal',
            hasResidentKey: true,
            hasUserVerification: true,
            isUserVerified: true,
        },
    });
    return { cdp, authenticatorId };
}

/**
 * Turn the authenticator's automatic user-presence simulation on or off.
 *
 * With it on, the virtual authenticator approves every ceremony the moment it
 * is asked — including the conditional (autofill) one PasskeyLogin.js arms on
 * the login page. Once a resident credential exists, opening /typo3/login then
 * logs the browser straight back into the backend before any assertion runs.
 */
async function setAutomaticPresence(cdp: CDPSession, authenticatorId: string, enabled: boolean): Promise<void> {
    await cdp.send('WebAuthn.setAutomaticPresenceSimulation', { authenticatorId, enabled });
}

async function removeVirtualAuthenticator(cdp: CDPSession, authenticatorId: string): Promise<void> {
    try {
        await cdp.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId });
        await cdp.send('WebAuthn.disable');
    } catch {
        // Ignore cleanup errors
    }
}

async function getAjaxUrl(page: Page, routeKey: string): Promise<string | null> {
    return page.evaluate((key: string) => {
        return (window as any).TYPO3?.settings?.ajaxUrls?.[key] ?? null;
    }, routeKey);
}

async function registerPasskey(page: Page): Promise<{ success: boolean; error?: string }> {
    const optionsUrl = await getAjaxUrl(page, 'passkeys_manage_registration_options');
    if (!optionsUrl) {
        return { success: false, error: 'AJAX URL passkeys_manage_registration_options not found in TYPO3.settings' };
    }

    let optResponse = await page.request.post(optionsUrl, {
        headers: { 'Content-Type': 'application/json' },
        data: {},
    });

    // Enrolling a credential is a Sudo Mode route (see
    // Configuration/Backend/AjaxRoutes.php): TYPO3 answers the first call with
    // 422 and the URI that takes the step-up. A real user types their password
    // into the modal at this point, so the test does the same and repeats the
    // request.
    if (optResponse.status() === 422) {
        const initialization = (await optResponse.json()).sudoModeInitialization;
        if (!initialization?.verifyActionUri) {
            return { success: false, error: '422 without sudoModeInitialization.verifyActionUri' };
        }
        const verified = await page.request.post(initialization.verifyActionUri, {
            form: { password: ADMIN_PASS },
        });
        if (!verified.ok()) {
            return { success: false, error: `Sudo-mode step-up ${verified.status()}: ${(await verified.text()).substring(0, 200)}` };
        }
        optResponse = await page.request.post(optionsUrl, {
            headers: { 'Content-Type': 'application/json' },
            data: {},
        });
    }

    if (!optResponse.ok()) {
        return { success: false, error: `Options ${optResponse.status()}: ${(await optResponse.text()).substring(0, 200)}` };
    }
    const optData = await optResponse.json();

    const credentialData = await page.evaluate(async (opts) => {
        const toBuf = (b64url: string): ArrayBuffer => {
            const b64 = b64url.replace(/-/g, '+').replace(/_/g, '/');
            const pad = (4 - (b64.length % 4)) % 4;
            const bin = atob(b64 + '='.repeat(pad));
            const buf = new Uint8Array(bin.length);
            for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
            return buf.buffer;
        };
        const fromBuf = (buf: ArrayBuffer): string => {
            const bytes = new Uint8Array(buf);
            let bin = '';
            for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
            return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
        };

        const cred = await navigator.credentials.create({
            publicKey: {
                challenge: toBuf(opts.challenge),
                rp: { name: opts.rp.name, id: opts.rp.id },
                user: {
                    id: toBuf(opts.user.id),
                    name: opts.user.name,
                    displayName: opts.user.displayName,
                },
                pubKeyCredParams: (opts.pubKeyCredParams || []).map((p: any) => ({ type: p.type, alg: p.alg })),
                timeout: opts.timeout || 60000,
                attestation: opts.attestation || 'none',
                authenticatorSelection: opts.authenticatorSelection || {},
                excludeCredentials: (opts.excludeCredentials || []).map((c: any) => ({
                    type: c.type,
                    id: toBuf(c.id),
                    transports: c.transports || [],
                })),
            },
        }) as PublicKeyCredential | null;
        if (!cred) return null;
        const att = cred.response as AuthenticatorAttestationResponse;
        return {
            id: fromBuf(cred.rawId),
            rawId: fromBuf(cred.rawId),
            type: cred.type,
            response: {
                clientDataJSON: fromBuf(att.clientDataJSON),
                attestationObject: fromBuf(att.attestationObject),
            },
        };
    }, optData.options);
    if (!credentialData) {
        return { success: false, error: 'navigator.credentials.create() returned null' };
    }

    const verifyUrl = await getAjaxUrl(page, 'passkeys_manage_registration_verify');
    if (!verifyUrl) {
        return { success: false, error: 'AJAX URL passkeys_manage_registration_verify not found in TYPO3.settings' };
    }

    const verifyResponse = await page.request.post(verifyUrl, {
        headers: { 'Content-Type': 'application/json' },
        data: {
            credential: credentialData,
            challengeToken: optData.challengeToken,
            label: KEY_LABEL,
        },
    });
    if (!verifyResponse.ok()) {
        return { success: false, error: `Verify ${verifyResponse.status()}: ${(await verifyResponse.text()).substring(0, 200)}` };
    }

    return { success: true };
}

/**
 * Remove the test key. Removing is a sudo mode route as well; after the
 * passkey confirmation the session holds the grant, otherwise the password
 * step-up of registerPasskey() is repeated here.
 */
async function cleanupTestCredentials(page: Page): Promise<void> {
    try {
        const listUrl = await getAjaxUrl(page, 'passkeys_manage_list');
        const removeUrl = await getAjaxUrl(page, 'passkeys_manage_remove');
        if (!listUrl || !removeUrl) return;
        const listResponse = await page.request.get(listUrl);
        if (!listResponse.ok()) return;
        const data = await listResponse.json();
        for (const cred of data.credentials || []) {
            if (cred.label !== KEY_LABEL) continue;
            const remove = () => page.request.post(removeUrl, {
                headers: { 'Content-Type': 'application/json' },
                data: { uid: cred.uid },
            });
            const response = await remove();
            if (response.status() === 422) {
                const initialization = (await response.json()).sudoModeInitialization;
                await page.request.post(initialization.verifyActionUri, { form: { password: ADMIN_PASS } });
                await remove();
            }
        }
    } catch { /* ignore cleanup errors */ }
}

/**
 * Put the test group back to its first level. A failed assertion can leave the
 * dialog open; the password answers it, as a user without the passkey would.
 * Errors here are logged, not thrown, so they cannot hide the failure that
 * left the state behind.
 */
async function restoreEnforcement(page: Page, select: Locator, initial: string): Promise<void> {
    try {
        const password = page.locator('#verify-sudo-mode input[name="password"]');
        if (await password.isVisible()) {
            await password.fill(ADMIN_PASS);
            await password.press('Enter');
            await expect(password).toBeHidden();
        }
        if (await select.inputValue() === initial) return;
        const restored = page.waitForResponse(isUpdateEnforcement);
        await select.selectOption(initial);
        if ((await restored).status() === 422) {
            await password.fill(ADMIN_PASS);
            await password.press('Enter');
        }
    } catch (error) {
        console.warn(`Could not restore the enforcement level: ${error}`);
    }
}

function isUpdateEnforcement(response: { url(): string; request(): { method(): string } }): boolean {
    return new URL(response.url()).pathname.endsWith('/passkeys/admin/update-enforcement')
        && response.request().method() === 'POST';
}

test.describe('Sudo mode confirmed with a passkey', () => {
    test('the passkey button grants the claim the dialog asked for', async ({ page }) => {
        await loginAsAdmin(page);
        const { cdp, authenticatorId } = await setupVirtualAuthenticator(page);

        await page.goto('/typo3/module/user/setup');
        await page.waitForLoadState('networkidle');
        const registered = await registerPasskey(page);
        expect(registered.success, `Registration failed: ${registered.error}`).toBe(true);

        // The registration took a password step-up, and its grant lives in the
        // session. A new session has none, so the next sudo mode route asks
        // again. Without automatic presence the conditional ceremony on the
        // login page does not log the browser in by itself.
        await setAutomaticPresence(cdp, authenticatorId, false);
        await page.context().clearCookies();
        await loginAsAdmin(page);

        await page.goto('/typo3/module/admin/passkeys');
        const dashboard = page.frameLocator('#typo3-contentIframe').locator('#passkey-dashboard');
        const select = dashboard.getByRole('row').filter({ hasText: ENFORCEMENT_GROUP }).getByRole('combobox');
        await expect(select).toBeEnabled();
        const initial = await select.inputValue();
        const next = initial === 'off' ? 'encourage' : 'off';

        try {
            const firstAttempt = page.waitForResponse(isUpdateEnforcement);
            await select.selectOption(next);
            expect((await firstAttempt).status()).toBe(422);

            const dialog = page.locator('typo3-backend-security-sudo-mode-form');
            const button = dialog.locator('.nr-passkeys-sudo button');
            await expect(button).toBeVisible();
            await expect(dialog.locator('input[type="password"]')).toBeVisible();

            const coreVerify = page.waitForResponse((response) =>
                new URL(response.url()).pathname.endsWith('/sudo-mode/verify')
                && !response.url().includes('/passkeys/'));
            const replayed = page.waitForResponse(isUpdateEnforcement);
            await setAutomaticPresence(cdp, authenticatorId, true);
            await button.click();

            const verified = await coreVerify;
            expect(verified.status()).toBe(200);
            expect(await verified.json()).toMatchObject({ message: 'accessGranted' });
            const response = await replayed;
            expect(response.status()).toBe(200);
            expect(await response.json()).toMatchObject({ status: 'ok', enforcement: next });
            await expect(dialog).toHaveCount(0);
        } finally {
            await restoreEnforcement(page, select, initial);
            await cleanupTestCredentials(page);
            await removeVirtualAuthenticator(cdp, authenticatorId);
        }
    });
});
