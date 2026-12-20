/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import type { FrameLocator, Page } from '@playwright/test';
import { test, expect, loginAsAdmin, ADMIN_PASS } from './fixtures';

// Documentation images are regenerated only when SCREENSHOT_DIR is set explicitly.
const SCREENSHOT_DIR = process.env.SCREENSHOT_DIR || '.Build/screenshots';

// The instance that runTests.sh -s e2e provisions lives in the repository, and
// the Playwright container mounts the repository at the same path. The test
// writes settings.php through the module and puts the file back afterwards.
// That is safe only on the instance the file belongs to: a failed run keeps its
// directory, and a later run against another TYPO3_BASE_URL would change that
// instance and restore only the local file. Build/Scripts/runTests.conf writes
// the address of the instance it provisioned into the directory; the test runs
// only when that address is the target of this run, and skips otherwise.
const INSTANCE_DIR = resolve(__dirname, '../../.Build/e2e-typo3');
const SETTINGS_FILE = resolve(INSTANCE_DIR, 'config/system/settings.php');
const TARGET_FILE = resolve(INSTANCE_DIR, 'e2e-target');
const GROUP = 'E2E MFA diagnosis';

function provisionedTarget(): string {
    try {
        return readFileSync(TARGET_FILE, 'utf8').trim();
    } catch {
        return '';
    }
}

// Decided when the file loads, so a foreign target is skipped before beforeEach logs in to it.
const PROVISIONED_TARGET = provisionedTarget();
const TARGETS_PROVISIONED_INSTANCE = PROVISIONED_TARGET !== '' && PROVISIONED_TARGET === (process.env.TYPO3_BASE_URL ?? '');

/**
 * Answers the sudo mode dialog of the core with the password, if it is open.
 */
async function confirmSudoMode(page: Page): Promise<void> {
    const password = page.locator('#verify-sudo-mode input[name="password"]');
    await password.waitFor({ state: 'visible', timeout: 10_000 }).catch(() => undefined);
    if (await password.isVisible()) {
        await password.fill(ADMIN_PASS);
        await password.press('Enter');
        await expect(password).toBeHidden();
    }
}

/**
 * Takes passkey out of the MFA providers of the group again, through the
 * record form, as an administrator would.
 */
async function removePasskeyFromGroup(page: Page, uid: string): Promise<void> {
    await page.goto(`/typo3/record/edit?edit[be_groups][${uid}]=edit`);
    const frame = page.frameLocator('#typo3-contentIframe');
    // FormEngine names each checkbox data[be_groups][<uid>][mfa_providers][<n>].
    const passkey = frame.locator(`input[type="checkbox"][name^="data[be_groups][${uid}][mfa_providers]["][value="passkey"]`);
    await expect(passkey).toBeAttached();
    // The field sits on a tab of the form; open it as a user would.
    const tab = await passkey.evaluate(element => element.closest('[role="tabpanel"], .tab-pane')?.id ?? '');
    if (tab !== '') {
        await frame.locator(`[aria-controls="${tab}"], [href="#${tab}"]`).first().click();
    }
    if (await passkey.isChecked()) {
        await passkey.uncheck();
    }
    await frame.locator('button[name="_savedok"]').first().click();
    await confirmSudoMode(page);
    await expect(frame.locator('.alert-danger, .callout-danger')).toHaveCount(0);
}

async function openPreviewFromConflict(page: Page): Promise<FrameLocator> {
    await page.goto('/typo3/module/admin/passkeys/mfa');
    const frame = page.frameLocator('#typo3-contentIframe');
    const conflict = frame.locator('[data-conflict="passkeyNotAllowed"]');
    await expect(conflict).toContainText('e2e_mfa_diagnosis');
    await conflict.getByRole('link', { name: 'Preview the fix' }).click();
    await expect(frame.locator('#passkey-mfa-fix-preview[data-goal="secondFactor"]')).toBeVisible();

    return frame;
}

test.describe('MFA fix', () => {
    test.beforeEach(async ({ page }) => {
        await loginAsAdmin(page);
    });

    test.describe('on the instance that runTests.sh -s e2e provisioned for this run', () => {
        test.skip(
            !TARGETS_PROVISIONED_INSTANCE,
            'changes settings.php, so it needs the instance that runTests.sh -s e2e provisioned for this TYPO3_BASE_URL',
        );

        test('previews the fix of a conflict, applies it and lists what was written', async ({ page }) => {
            const settingsBefore = readFileSync(SETTINGS_FILE, 'utf8');

            const errors: string[] = [];
            page.on('pageerror', error => errors.push(error.message));
            let groupUid = '';
            let failure: unknown = null;

            try {
                const frame = await openPreviewFromConflict(page);
                const changes = frame.locator('#passkey-mfa-fix-changes');

                // The group gets the passkey; nothing is written before the confirmation.
                const groupRow = changes.locator('tr[data-target="groupRecord"][data-setting="mfa_providers"]').filter({ hasText: GROUP });
                await expect(groupRow).toHaveAttribute('data-disposition', 'write');
                await expect(groupRow).toContainText('totp');
                await expect(groupRow).toContainText('totp,passkey');
                groupUid = await groupRow.getAttribute('data-record') ?? '';
                expect(groupUid).not.toBe('');

                // A group that lists no provider grants none; the fix leaves it as it is.
                await expect(changes.locator('tr[data-target="groupRecord"]').filter({ hasText: 'E2E passkey enforcement' }))
                    .toHaveAttribute('data-disposition', 'skipped');

                const recommended = changes.locator('tr[data-setting="BE/recommendedMfaProvider"]');
                await expect(recommended).toContainText('passkey');
                const recommendedDisposition = await recommended.getAttribute('data-disposition');

                const confirm = frame.locator('#passkey-mfa-fix-confirm');
                await expect(confirm).toBeVisible();
                const apply = confirm.getByRole('button', { name: /^Apply \d+ changes?$/ });

                await page.setViewportSize({ width: 1280, height: 1300 });
                await page.screenshot({ path: `${SCREENSHOT_DIR}/Administration/MfaFix.png` });
                await page.setViewportSize({ width: 1280, height: 720 });

                // The confirmation is reachable with the keyboard.
                await apply.focus();
                await expect(apply).toBeFocused();

                await apply.press('Enter');
                await confirmSudoMode(page);

                const outcomes = frame.locator('#passkey-mfa-fix-outcomes');
                await expect(frame.locator('#passkey-mfa-fix-result')).toBeVisible();
                await expect(outcomes.locator(`tr[data-target="groupRecord"][data-record="${groupUid}"][data-setting="mfa_providers"]`))
                    .toHaveAttribute('data-written', '1');
                await expect(outcomes.locator('tr[data-setting="BE/recommendedMfaProvider"]'))
                    .toHaveAttribute('data-written', recommendedDisposition === 'write' ? '1' : '0');
                await expect(outcomes.locator('tr[data-target="groupRecord"]').filter({ hasText: 'E2E passkey enforcement' }))
                    .toHaveAttribute('data-written', '0');

                // The MFA view lists the passkey for the group and reports no group that forbids it.
                await page.goto('/typo3/module/admin/passkeys/mfa');
                const view = page.frameLocator('#typo3-contentIframe').locator('#passkey-mfa-diagnosis');
                await expect(view.locator('#passkey-mfa-groups').getByRole('row').filter({ hasText: GROUP })).toContainText('Passkey');
                await expect(view.locator('[data-conflict="passkeyNotAllowed"]')).toHaveCount(0);
                expect(errors).toEqual([]);
            } catch (error) {
                failure = error;
            }

            // Restore in every case; a failed restore must not hide the first failure.
            writeFileSync(SETTINGS_FILE, settingsBefore);
            try {
                if (groupUid !== '') {
                    await removePasskeyFromGroup(page, groupUid);
                }
            } catch (error) {
                failure ??= error;
            }
            if (failure !== null) {
                throw failure;
            }

            // The instance is back in the state the other specs expect.
            expect(readFileSync(SETTINGS_FILE, 'utf8')).toBe(settingsBefore);
            await page.goto('/typo3/module/admin/passkeys/mfa');
            await expect(page.frameLocator('#typo3-contentIframe').locator('[data-conflict="passkeyNotAllowed"]'))
                .toContainText('e2e_mfa_diagnosis');
        });
    });

    test('previews the enforcement of a group without writing', async ({ page }) => {
        await page.goto('/typo3/module/admin/passkeys/mfa');
        const frame = page.frameLocator('#typo3-contentIframe');
        await frame.locator('#passkey-mfa-fix-open').click();

        const form = frame.locator('#passkey-mfa-fix-goal-enforcement');
        const group = form.getByLabel('Backend group');
        const value = await group.locator('option', { hasText: GROUP }).first().getAttribute('value');
        await group.selectOption(value ?? '');
        await form.getByLabel('Enforcement level').selectOption('enforced');
        // A grace period other than the group's own, so a grace row would show if it were used.
        await form.getByLabel('Grace period in days').fill('30');
        await form.getByRole('button').click();

        const changes = frame.locator('#passkey-mfa-fix-changes');
        await expect(changes.locator('tr[data-setting="passkey_enforcement"]')).toContainText('enforced');
        // The grace period applies only to the level "Required".
        await expect(changes.locator('tr[data-setting="passkey_grace_period_days"]')).toHaveCount(0);
        await expect(frame.locator('#passkey-mfa-fix-confirm')).toBeVisible();
    });

    test('previews another level with any grace period and keeps the bounds for "Required"', async ({ page }) => {
        await page.goto('/typo3/module/admin/passkeys/mfa');
        const frame = page.frameLocator('#typo3-contentIframe');
        await frame.locator('#passkey-mfa-fix-open').click();

        const form = frame.locator('#passkey-mfa-fix-goal-enforcement');
        const group = form.getByLabel('Backend group');
        const value = await group.locator('option', { hasText: GROUP }).first().getAttribute('value');
        await group.selectOption(value ?? '');
        const level = form.getByLabel('Enforcement level');
        const graceDays = form.getByLabel('Grace period in days');

        // "Enforced" has no grace period, so a value outside 1 to 365 must not stop the preview.
        await level.selectOption('enforced');
        await graceDays.fill('0');
        await form.getByRole('button').click();
        await expect(frame.locator('#passkey-mfa-fix-preview[data-goal="enforcement"]')).toBeVisible();
        await expect(frame.locator('#passkey-mfa-fix-changes tr[data-setting="passkey_enforcement"]')).toContainText('enforced');

        // For "Required" the browser still refuses a grace period outside 1 to 365.
        await expect(level).toHaveValue('enforced');
        await level.selectOption('required');
        await graceDays.fill('0');
        expect(await graceDays.evaluate((input: HTMLInputElement) => input.validity.rangeUnderflow)).toBe(true);
        await graceDays.fill('366');
        expect(await graceDays.evaluate((input: HTMLInputElement) => input.validity.rangeOverflow)).toBe(true);
        await graceDays.fill('7');
        expect(await graceDays.evaluate((input: HTMLInputElement) => input.checkValidity())).toBe(true);
    });

    test('renders the preview in the dark colour scheme', async ({ page }) => {
        await page.emulateMedia({ colorScheme: 'dark' });
        const frame = await openPreviewFromConflict(page);
        await expect(frame.locator('#passkey-mfa-fix-changes')).toBeVisible();
        await page.setViewportSize({ width: 1280, height: 1300 });
        await page.screenshot({ path: '.Build/screenshots/Administration/MfaFixDark.png' });
    });
});
