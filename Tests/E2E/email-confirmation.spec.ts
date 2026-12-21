import { readFileSync, rmSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import type { APIRequestContext, Page } from '@playwright/test';
import { test, expect, ADMIN_PASS } from './fixtures';

/**
 * The email confirmation of the MFA setup (option mfaSetupEmailConfirmation).
 *
 * The option is on only while this file keeps e2e-email-confirmation in the
 * instance directory that runTests.sh -s e2e provisions; Build/Scripts/runTests.conf
 * reads that file in additional.php and writes every mail of the instance to
 * e2e-mail.mbox in the same directory. The spec runs only on the instance whose
 * address Build/Scripts/runTests.conf recorded as this run's target, as
 * mfa-fix.spec.ts does, and takes the flag away again afterwards.
 *
 * e2e_email_confirmation (with an address) and e2e_email_confirmation_none
 * (without) are defined in Tests/Fixtures/e2e-admin.sql and must set up MFA.
 * The mail limit is one per minute and user. beforeEach clears the limits of
 * these users, so a retry or a repetition of a test that sent a mail is not
 * refused: the browser has no database access, so the spec creates
 * e2e-reset-mail-limits, makes one request, and removes the file; while the file
 * exists, additional.php (Build/Scripts/runTests.conf) clears the limits.
 *
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

const INSTANCE_DIR = resolve(__dirname, '../../.Build/e2e-typo3');
const FLAG_FILE = resolve(INSTANCE_DIR, 'e2e-email-confirmation');
const RESET_FILE = resolve(INSTANCE_DIR, 'e2e-reset-mail-limits');
const MAIL_FILE = resolve(INSTANCE_DIR, 'e2e-mail.mbox');
const TARGET_FILE = resolve(INSTANCE_DIR, 'e2e-target');

const WITH_ADDRESS = 'e2e_email_confirmation';
const WITHOUT_ADDRESS = 'e2e_email_confirmation_none';

function provisionedTarget(): string {
    try {
        return readFileSync(TARGET_FILE, 'utf8').trim();
    } catch {
        return '';
    }
}

const PROVISIONED_TARGET = provisionedTarget();
const TARGETS_PROVISIONED_INSTANCE = PROVISIONED_TARGET !== '' && PROVISIONED_TARGET === (process.env.TYPO3_BASE_URL ?? '');

/** The mails of the instance, with quoted-printable line breaks and escapes undone. */
function mails(): string {
    return readFileSync(MAIL_FILE, 'utf8')
        .replace(/=\r?\n/g, '')
        .replace(/=([0-9A-F]{2})/g, (_, hex: string) => String.fromCharCode(parseInt(hex, 16)));
}

/** The code of the newest mail, which must be addressed to the given address. */
function mailedCode(address: string): string {
    const all = mails();
    const codes = [...all.matchAll(/ is (\d{6})\. It is valid/g)];
    expect(codes.length).toBeGreaterThan(0);
    const last = codes[codes.length - 1];
    const header = all.slice(all.lastIndexOf('To:', last.index));
    expect(header.slice(0, 200)).toContain(address);

    return last[1];
}

/** Clears the mail and entry limits of the test users: one request while the reset file exists. */
async function clearMailLimits(request: APIRequestContext): Promise<void> {
    writeFileSync(RESET_FILE, '1');
    try {
        const response = await request.get('/typo3/login');
        expect(response.ok(), 'request that clears the limits').toBe(true);
    } finally {
        rmSync(RESET_FILE, { force: true });
    }
}

async function passwordLogin(page: Page, username: string): Promise<void> {
    await page.goto('/typo3/login');
    await page.locator('input[name="username"]').fill(username);
    await page.locator('input[name="p_field"]').fill(ADMIN_PASS);
    await page.locator('#t3-login-submit').click();
    await page.waitForLoadState('networkidle');
}

/** The forced setup after login, with the provider chosen: the page asks for the code. */
async function chooseAuthenticatorApp(page: Page, username: string): Promise<void> {
    await passwordLogin(page, username);
    expect(new URL(page.url()).pathname).toContain('/setup/mfa');
    await page.locator('a[href*="identifier=totp"]').click();
    await expect(page.getByRole('heading', { name: 'Confirm your email address' })).toBeVisible();
}

test.describe.configure({ mode: 'serial' });

test.describe('MFA setup confirmed by email', () => {
    test.skip(!TARGETS_PROVISIONED_INSTANCE, 'Needs the instance that runTests.sh -s e2e provisioned for this run.');

    test.beforeAll(() => {
        writeFileSync(FLAG_FILE, '1');
    });

    test.afterAll(() => {
        rmSync(FLAG_FILE, { force: true });
        rmSync(RESET_FILE, { force: true });
    });

    test.beforeEach(async ({ request }) => {
        await clearMailLimits(request);
    });

    test('the setup of a provider asks for the code first and then shows the setup', async ({ page }) => {
        await chooseAuthenticatorApp(page, WITH_ADDRESS);
        await expect(page.locator('#mfaSetupController')).toHaveCount(0);

        await page.getByRole('button', { name: 'Send code' }).click();
        await expect(page.getByRole('status')).toContainText('A code was sent');

        // A wrong code is refused and keeps the page.
        const code = mailedCode('e2e-confirmation@example.test');
        await page.getByLabel('Code').fill(code === '000000' ? '000001' : '000000');
        await page.getByRole('button', { name: 'Confirm' }).click();
        await expect(page.getByRole('alert')).toContainText('The code is not correct.');

        await page.getByLabel('Code').fill(code);
        await page.getByRole('button', { name: 'Confirm' }).click();
        await expect(page).toHaveURL(/identifier=totp/);
        await expect(page.getByRole('heading', { name: 'Confirm your email address' })).toHaveCount(0);
        await expect(page.locator('#mfaSetupController')).toBeAttached();
    });

    test('a user without an email address is told so and cannot set up a factor', async ({ page }) => {
        await chooseAuthenticatorApp(page, WITHOUT_ADDRESS);

        await page.getByRole('button', { name: 'Send code' }).click();

        await expect(page.getByRole('alert')).toContainText('has no valid email address');
        await expect(page.locator('#mfaSetupController')).toHaveCount(0);
    });
});
