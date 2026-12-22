import { createHmac } from 'node:crypto';
import { Page } from '@playwright/test';
import { test, expect, ADMIN_PASS } from './fixtures';

/**
 * Confirms TYPO3's sudo mode dialog with the code of an authenticator app.
 *
 * e2e_sudo_totp (Tests/Fixtures/e2e-admin.sql) has an authenticator app and no
 * passkey. The MFA module of the user settings is a sudo mode route of the
 * core, so opening it brings up the dialog. A user who signs in through an
 * identity provider knows no password for it; the test never types one there.
 *
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

const TOTP_USER = 'e2e_sudo_totp';
// The synthetic base32 secret of the fixture.
const TOTP_SECRET = 'JBSWY3DPEHPK3PXP';
const SCREENSHOT_DIR = process.env.SCREENSHOT_DIR || '.Build/screenshots';

function totpCode(offset = 0): string {
    const bits = [...TOTP_SECRET]
        .map((char) => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(char).toString(2).padStart(5, '0'))
        .join('');
    const key = Buffer.from((bits.match(/.{8}/g) ?? []).map((byte) => parseInt(byte, 2)));
    const counter = Buffer.alloc(8);
    counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000) + offset));
    const hash = createHmac('sha1', key).update(counter).digest();
    const start = hash[hash.length - 1] & 0xf;
    return String((hash.readUInt32BE(start) & 0x7fffffff) % 1_000_000).padStart(6, '0');
}

function wrongCode(): string {
    const near = [-2, -1, 0, 1, 2].map(totpCode);
    return ['000000', '111111', '222222', '333333', '444444', '555555'].find((code) => !near.includes(code)) as string;
}

async function login(page: Page): Promise<void> {
    await page.goto('/typo3/login');
    await page.locator('input[name="username"]').fill(TOTP_USER);
    await page.locator('input[name="p_field"]').fill(ADMIN_PASS);
    await page.locator('#t3-login-submit').click();
    await page.locator('input[name="totp"]').fill(totpCode());
    await page.locator('input[name="totp"]').press('Enter');
    await expect(page.locator('#typo3-contentIframe')).toBeAttached();
}

test('the code of the authenticator app opens the MFA module', async ({ page }) => {
    await login(page);
    await page.goto('/typo3/module/user/setup');
    const content = page.frameLocator('#typo3-contentIframe');
    // The link sits on a tab of the user settings that may not be the open one.
    await content.locator('a[href*="/typo3/mfa"]').first().dispatchEvent('click');

    const dialog = page.locator('typo3-backend-security-sudo-mode-form');
    const code = dialog.getByLabel('Code from your authenticator app');
    await expect(code).toBeVisible();
    await expect(dialog.locator('input[type="password"]')).toBeVisible();
    await expect(dialog.getByRole('button', { name: 'Confirm with passkey' })).toHaveCount(0);
    await page.screenshot({ path: `${SCREENSHOT_DIR}/SudoMode/SudoModeTotp.png` });

    // A wrong code is refused, says so and leaves the dialog usable.
    await code.fill(wrongCode());
    await code.press('Enter');
    await expect(dialog.getByRole('alert')).toContainText('wrong or has expired');
    await expect(code).toHaveValue('');
    await page.screenshot({ path: `${SCREENSHOT_DIR}/SudoMode/SudoModeTotpWrong.png` });

    // The button in the footer confirms the code, although the password is empty.
    const coreVerify = page.waitForResponse((response) =>
        new URL(response.url()).pathname.endsWith('/sudo-mode/verify')
        && !response.url().includes('/passkeys/'));
    await code.fill(totpCode());
    await page.locator('button[name="verify"]').click();

    const verified = await coreVerify;
    expect(verified.status()).toBe(200);
    expect(await verified.json()).toMatchObject({ message: 'accessGranted' });
    await expect(dialog).toHaveCount(0);
    await expect(content.locator('a[href*="identifier=passkey"]').first()).toBeAttached();
    await page.screenshot({ path: `${SCREENSHOT_DIR}/SudoMode/SudoModeTotpDone.png` });
});
