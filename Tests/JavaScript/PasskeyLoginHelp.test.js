/**
 * Tests for the "What are passkeys?" toggle that the SHIPPED login module
 * adds to the backend login form.
 *
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
import { describe, it, expect, beforeEach, vi } from 'vitest';

function helpToggle() {
    return document.querySelector('button[aria-controls="passkey-help-content"]');
}

beforeEach(async () => {
    vi.resetModules();
    sessionStorage.clear();
    document.body.innerHTML = `
        <form id="typo3-login-form">
            <input id="t3-username" name="username" />
            <input class="t3js-login-userident-field" name="userident" />
            <div id="t3-login-submit-section"></div>
        </form>
    `;
    Object.defineProperty(window, 'isSecureContext', { value: true, configurable: true });
    window.PublicKeyCredential = function () {};
    window.NrPasskeysBeConfig = {
        loginOptionsUrl: 'https://example.test/typo3/passkeys/login/options',
        loginVerifyUrl: 'https://example.test/typo3/passkeys/login/verify',
        rpId: 'example.test',
        origin: 'https://example.test',
    };
    await import('../../Resources/Public/JavaScript/PasskeyLogin.js');
});

describe('PasskeyLogin — help toggle', () => {
    it('is a button that names the closed panel it controls', () => {
        const panel = document.getElementById('passkey-help-content');

        expect(helpToggle()).not.toBeNull();
        expect(helpToggle().textContent).toBe('What are passkeys?');
        expect(helpToggle().getAttribute('aria-expanded')).toBe('false');
        expect(panel.classList.contains('d-none')).toBe(true);
    });

    it('keeps aria-expanded in step with the panel', () => {
        const panel = document.getElementById('passkey-help-content');

        helpToggle().click();
        expect(panel.classList.contains('d-none')).toBe(false);
        expect(helpToggle().getAttribute('aria-expanded')).toBe('true');

        helpToggle().click();
        expect(panel.classList.contains('d-none')).toBe(true);
        expect(helpToggle().getAttribute('aria-expanded')).toBe('false');
    });

    it('does not submit the login form', () => {
        const submitted = vi.fn((event) => event.preventDefault());
        document.getElementById('typo3-login-form').addEventListener('submit', submitted);

        helpToggle().click();

        expect(submitted).not.toHaveBeenCalled();
    });
});
