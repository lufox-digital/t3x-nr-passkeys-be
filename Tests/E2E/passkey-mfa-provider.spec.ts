import { APIResponse, Browser, CDPSession, Page } from '@playwright/test';
import { test, expect, ADMIN_PASS, loginAsAdmin } from './fixtures';

/**
 * A passkey as the MFA provider "Passkey" on the core MFA pages.
 *
 * e2e_passkey_mfa_setup (Tests/Fixtures/e2e-admin.sql) must set up MFA
 * (user TSconfig auth.mfa.required = 1) and has no provider yet. The core
 * setup page has to offer the passkey beside TOTP; setting it up registers a
 * passkey through the core form, a later password login asks for that
 * passkey as the second factor, and a passkey login is let through without
 * a second prompt. The edit page of the provider lists the passkeys and adds,
 * renames and removes them.
 *
 * Each test first puts its user back into the fixture state, so a retry or a
 * second run on the same database starts where the first run started.
 *
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

const MFA_USER = 'e2e_passkey_mfa_setup';
const MODULE_USER = 'e2e_passkey_mfa_module';
const EDIT_USER = 'e2e_passkey_mfa_edit';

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

/**
 * Puts a fixture user back into the state of Tests/Fixtures/e2e-admin.sql: no
 * MFA provider and no passkey that still counts. A test that stopped after the
 * setup leaves both behind, and the next attempt would then be asked for the
 * passkey of an authenticator the new browser does not have.
 *
 * The browser has no access to the database, so an administrator does it in
 * the backend: the core deactivates the MFA providers and the passkey
 * administration revokes the passkeys. Revoked passkeys stay in the table and
 * count for nothing.
 */
async function resetMfaUser(browser: Browser, username: string): Promise<void> {
    const context = await browser.newContext();
    try {
        const page = await context.newPage();
        await loginAsAdmin(page);

        const ajaxUrl = async (key: string, query: Record<string, string> = {}): Promise<string> => {
            const route = await page.evaluate((k: string) => (window as any).TYPO3?.settings?.ajaxUrls?.[k] ?? null, key);
            expect(route, `AJAX URL ${key}`).toBeTruthy();
            const url = new URL(route, 'http://localhost');
            for (const [name, value] of Object.entries(query)) {
                url.searchParams.set(name, value);
            }
            return url.pathname + url.search;
        };
        // Sudo mode answers the first call to a protected route with 422.
        const send = async (call: () => Promise<APIResponse>): Promise<unknown> => {
            let response = await call();
            if (response.status() === 422) {
                const verifyActionUri = (await response.json()).sudoModeInitialization?.verifyActionUri;
                expect(verifyActionUri, 'sudo mode verify URI').toBeTruthy();
                const verified = await page.request.post(verifyActionUri, { form: { password: ADMIN_PASS } });
                expect(verified.ok(), 'sudo mode verification').toBe(true);
                response = await call();
            }
            expect(response.status(), await response.text()).toBe(200);
            return response.json();
        };

        const searchUrl = await ajaxUrl('livesearch', { query: username });
        const search = await send(() => page.request.get(searchUrl)) as { results: { itemTitle: string; extraData: { table: string; uid: number } }[] };
        const matches = search.results.filter((item) => item.extraData.table === 'be_users' && item.itemTitle === username);
        expect(matches, `backend user ${username}`).toHaveLength(1);
        const uid = matches[0].extraData.uid;

        // Without a provider name the core deactivates every active provider,
        // and answers success false when there was none.
        const mfaUrl = await ajaxUrl('mfa');
        const mfa = await send(() => page.request.post(mfaUrl, {
            form: { action: 'deactivate', userId: String(uid), tableName: 'be_users' },
        })) as { remaining: number };
        expect(mfa.remaining, 'active MFA providers').toBe(0);

        const revokeUrl = await ajaxUrl('passkeys_admin_revoke_all');
        await send(() => page.request.post(revokeUrl, { data: { beUserUid: uid } }));
        const listUrl = await ajaxUrl('passkeys_admin_list', { beUserUid: String(uid) });
        const list = await send(() => page.request.get(listUrl)) as { credentials: { isRevoked: boolean }[] };
        expect(list.credentials.filter((credential) => !credential.isRevoked), 'passkeys').toEqual([]);
    } finally {
        await context.close();
    }
}

test('passkey is offered, set up and asked for as the second factor', async ({ page, browser }) => {
    await resetMfaUser(browser, MFA_USER);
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

test('passkey is chosen in the MFA module, confirmed again and asked for', async ({ page, browser }) => {
    await resetMfaUser(browser, MODULE_USER);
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

test('passkeys are added, renamed and removed on the edit page of the provider', async ({ page, browser }) => {
    // The test passes several core dialogs.
    test.setTimeout(60_000);
    await resetMfaUser(browser, EDIT_USER);
    const { cdp, authenticatorId } = await addAuthenticator(page);
    await presence(cdp, authenticatorId, false);
    await passwordLogin(page, EDIT_USER);

    const frame = page.frameLocator('#typo3-contentIframe');
    const sudoPassword = page.getByRole('dialog').getByLabel('Password');
    const confirmSudoMode = async (): Promise<void> => {
        await expect(sudoPassword).toBeVisible({ timeout: 15000 });
        await sudoPassword.fill(ADMIN_PASS);
        await page.getByRole('dialog').getByRole('button', { name: 'Verify', exact: true }).click();
        await expect(sudoPassword).toHaveCount(0);
    };
    await page.goto('/typo3/module/user/setup');
    await frame.getByRole('tab', { name: /security/i }).click();
    await frame.locator('a.btn[href*="/mfa"]').click();
    await confirmSudoMode();

    // The setup registers the first passkey.
    const card = frame.locator('#passkey-provider');
    const save = frame.locator('button[form="mfaConfigurationController"]');
    await card.locator('a[href*="action=setup"]').click();
    await frame.locator('input[name="nrPasskeyLabel"]').fill('Laptop');
    await presence(cdp, authenticatorId, true);
    await save.click();
    await card.locator('a[href*="action=edit"]').click();
    await presence(cdp, authenticatorId, false);

    const rows = frame.locator('#passkey-list-body tr');
    const nameField = frame.getByLabel('Name of the new passkey');
    const status = frame.locator('#passkey-status');
    await expect(rows).toHaveCount(1);
    await expect(rows.first()).toContainText('Laptop');

    // From here on only Save may post the core form.
    const corePosts: string[] = [];
    page.on('request', (request) => {
        const url = new URL(request.url());
        if (request.method() === 'POST' && url.pathname.endsWith('/typo3/mfa')) {
            corePosts.push(request.postData() ?? '');
        }
    });

    // An authenticator refuses a second passkey for the same account, so the
    // second one comes from another device.
    await cdp.send('WebAuthn.addVirtualAuthenticator', {
        options: {
            protocol: 'ctap2',
            transport: 'usb',
            hasResidentKey: true,
            hasUserVerification: true,
            isUserVerified: true,
            automaticPresenceSimulation: true,
        },
    });
    await nameField.fill('Security key');
    await nameField.press('Enter');
    await confirmSudoMode();
    await expect(rows).toHaveCount(2);
    await expect(frame.locator('#passkey-count')).toHaveText('2');
    await expect(status).toHaveText('Passkey registered successfully.');
    await expect(nameField).toBeFocused();
    await page.screenshot({ path: `${SCREENSHOT_DIR}/Mfa/MfaEditPasskeys.png` });

    // Escape keeps the name, Enter saves it. The focus returns to the button.
    await frame.getByRole('button', { name: 'Rename passkey "Security key"' }).click();
    const newName = frame.getByLabel('New name for this passkey');
    await newName.fill('Discarded');
    await newName.press('Escape');
    const rename = frame.getByRole('button', { name: 'Rename passkey "Security key"' });
    await expect(rename).toBeFocused();
    await rename.click();
    await newName.fill('Office key');
    await newName.press('Enter');
    await expect(status).toHaveText('Passkey renamed successfully.');
    await expect(frame.getByRole('button', { name: 'Rename passkey "Office key"' })).toBeFocused();

    const remove = async (name: string): Promise<void> => {
        await frame.getByRole('button', { name: `Remove passkey "${name}"` }).click();
        const dialog = page.getByRole('dialog').filter({ hasText: `remove the passkey "${name}"` });
        await dialog.getByRole('button', { name: 'Remove', exact: true }).click();
        await expect(dialog).toHaveCount(0);
    };
    // On a slow server, too, the list is final when the dialog is gone. A row
    // drawn later would take the click of a fast user, who sees no effect.
    await page.route(/\/passkeys\/manage\/list/, async (route) => {
        await new Promise((resolve) => setTimeout(resolve, 300));
        await route.continue();
    });
    await remove('Office key');
    expect(await rows.count()).toBe(1);
    await expect(status).toHaveText('Passkey removed successfully.');
    await expect(frame.getByRole('button', { name: 'Rename passkey "Laptop"' })).toBeFocused();

    // TYPO3 14 shows its messages above the button until they disappear.
    await expect(page.locator('typo3-notification-message')).toHaveCount(0, { timeout: 15000 });

    // The last passkey stays while the provider is active, and the reason stays readable.
    await remove('Laptop');
    await expect(page.locator('typo3-notification-message').filter({ hasText: 'Cannot remove your last passkey' })).toBeVisible();
    await expect(frame.getByRole('button', { name: 'Remove passkey "Laptop"' })).toBeFocused();
    await expect(rows).toHaveCount(1);

    // Save belongs to the core: it posts the default provider and no passkey field.
    expect(corePosts).toEqual([]);
    const defaultProvider = frame.getByLabel('Use as default provider');
    const wasDefault = await defaultProvider.isChecked();
    await defaultProvider.setChecked(!wasDefault);
    await save.click();
    await expect(frame.locator('.alert-success, .callout-success').first()).toBeVisible({ timeout: 15000 });
    expect(await defaultProvider.isChecked()).toBe(!wasDefault);
    expect(corePosts).toHaveLength(1);
    const fields = [...corePosts[0].matchAll(/name="([^"]+)"/g)].map((match) => match[1]);
    expect(fields.filter((field) => !['identifier', 'save', 'defaultProvider'].includes(field))).toEqual([]);
    await expect(rows).toHaveCount(1);
});
