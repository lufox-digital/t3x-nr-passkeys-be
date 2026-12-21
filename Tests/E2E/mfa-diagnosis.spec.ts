/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
import { test, expect, loginAsAdmin } from './fixtures';

// Documentation images are regenerated only when SCREENSHOT_DIR is set explicitly.
const SCREENSHOT_DIR = process.env.SCREENSHOT_DIR || '.Build/screenshots';

test.describe('MFA diagnosis', () => {
    test.beforeEach(async ({ page }) => {
        await loginAsAdmin(page);
    });

    test('shows the MFA settings and the seeded conflicts', async ({ page }) => {
        const errors: string[] = [];
        page.on('pageerror', error => errors.push(error.message));

        await page.goto('/typo3/module/admin/passkeys/mfa');
        const frame = page.frameLocator('#typo3-contentIframe');
        const view = frame.locator('#passkey-mfa-diagnosis');
        await expect(view).toBeVisible();

        const notAllowed = view.locator('[data-conflict="passkeyNotAllowed"]');
        await expect(notAllowed).toContainText('e2e_mfa_diagnosis');
        await expect(notAllowed).toContainText('E2E MFA diagnosis');
        await expect(notAllowed).toContainText('cannot sign in');
        // The locked passkey provider is not offered to this user, so unlocking it would not help:
        // the diagnosis lists it under "passkey not allowed" only.
        await expect(view.locator('[data-conflict="lockedProvider"]', { hasText: 'e2e_mfa_diagnosis' })).toHaveCount(0);
        await expect(view.locator('[data-conflict="recommendedProviderNotPasskey"]')).toContainText('e2e_mfa_recommended');

        const notOffered = view.locator('[data-conflict="activeProviderNotOffered"]');
        await expect(notOffered).toContainText('e2e_mfa_not_offered');
        await expect(notOffered).toContainText('Asked first, not offered: Time-based one-time password (not in the MFA providers of the user\'s groups)');
        await expect(notOffered).not.toContainText('e2e_mfa_diagnosis');

        await expect(view.locator('#passkey-mfa-system-settings')).toContainText('BE/requireMfa');
        await expect(view.locator('#passkey-mfa-extension-settings')).toContainText('skipMfaOnPasskeyAuth');
        await expect(view.locator('#passkey-mfa-groups').getByRole('row').filter({ hasText: 'E2E MFA recommended' })).toBeVisible();

        // Every heading of the view is a real heading, and the user links are named.
        await expect(view.getByRole('heading', { level: 1 })).toHaveCount(1);
        await expect(notAllowed.getByRole('link', { name: 'e2e_mfa_diagnosis' })).toBeVisible();

        // The docheader menu lists the view and marks it.
        // TYPO3 13 renders it as a select, TYPO3 14 as a dropdown button.
        const select = frame.getByRole('combobox', { name: 'Passkey Management' });
        if (await select.count() > 0) {
            await expect(select.locator('option:checked')).toHaveText('MFA');
        } else {
            // The dropdown button shows the active item.
            await expect(frame.getByRole('button').filter({ hasText: 'MFA' })).toBeVisible();
        }
        expect(errors).toEqual([]);

        // The module scrolls inside its iframe, so a tall viewport shows all of it.
        await page.setViewportSize({ width: 1280, height: 2200 });
        await page.screenshot({ path: `${SCREENSHOT_DIR}/Administration/MfaDiagnosis.png` });
    });

    test('renders in the dark colour scheme', async ({ page }) => {
        await page.emulateMedia({ colorScheme: 'dark' });
        await page.goto('/typo3/module/admin/passkeys/mfa');
        const view = page.frameLocator('#typo3-contentIframe').locator('#passkey-mfa-diagnosis');
        await expect(view).toBeVisible();
        await expect(view.locator('[data-conflict="passkeyNotAllowed"]')).toBeVisible();
        await page.setViewportSize({ width: 1280, height: 2200 });
        await page.screenshot({ path: '.Build/screenshots/Administration/MfaDiagnosisDark.png' });
    });
});
