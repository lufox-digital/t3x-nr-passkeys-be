/**
 * The email confirmation of the passkey registration in the user settings:
 * a 403 emailConfirmationRequired opens a dialog, the right code retries the
 * registration step, a closed dialog ends it like a cancelled browser prompt.
 *
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
import { describe, it, expect, beforeEach } from 'vitest';
import { requests, respondWith, resetRequests } from './Stubs/ajax-request.js';
import { modals, press } from './Stubs/modal.js';

const { default: management } = await import('@netresearch/nr-passkeys-be/PasskeyManagement.js');
const { isEmailConfirmationRequired } = await import('@netresearch/nr-passkeys-be/Util/EmailConfirmation.js');

const OPTIONS_URL = '/typo3/ajax/passkeys/manage/registration/options';
const CODE_URL = '/typo3/ajax/passkeys/manage/email-code';

function forbidden() {
    return {
        response: new Response(
            JSON.stringify({ error: 'Confirm your email address first.', emailConfirmationRequired: true }),
            { status: 403 },
        ),
    };
}

function failure(status, error) {
    return { response: new Response(JSON.stringify({ error }), { status }) };
}

async function nextModal() {
    while (modals.length === 0) {
        await new Promise((r) => setTimeout(r, 0));
    }
    return modals[modals.length - 1];
}

describe('PasskeyManagement email confirmation', () => {
    beforeEach(() => {
        resetRequests();
        modals.length = 0;
        management.emailCodeUrl = CODE_URL;
    });

    it('sends a registration step straight through when no confirmation is asked for', async () => {
        const response = await management.postRegistration(OPTIONS_URL, {});
        expect(await response.resolve()).toEqual({ status: 'ok' });
        expect(requests.map((r) => r.url)).toEqual([OPTIONS_URL]);
        expect(modals).toHaveLength(0);
    });

    it('asks for the code on a 403 and sends the step again once the code is right', async () => {
        let optionsCalls = 0;
        respondWith((request) => {
            if (request.url === OPTIONS_URL) {
                optionsCalls += 1;
                if (optionsCalls === 1) {
                    throw forbidden();
                }
                return { options: {}, challengeToken: 't' };
            }
            return { status: request.body.step === 'send' ? 'sent' : 'ok' };
        });

        const pending = management.postRegistration(OPTIONS_URL, {});
        const modal = await nextModal();
        press(modal, 'send');
        await new Promise((r) => setTimeout(r, 0));
        modal.content.querySelector('input').value = '123456';
        press(modal, 'confirm');
        const response = await pending;

        expect(await response.resolve()).toEqual({ options: {}, challengeToken: 't' });
        expect(requests.map((r) => [r.url, r.body])).toEqual([
            [OPTIONS_URL, {}],
            [CODE_URL, { step: 'send' }],
            [CODE_URL, { step: 'verify', code: '123456' }],
            [OPTIONS_URL, {}],
        ]);
        expect(modal.hidden).toBe(true);
    });

    it('shows the server message for a wrong code and keeps the dialog open', async () => {
        respondWith((request) => {
            if (request.url === OPTIONS_URL) {
                throw forbidden();
            }
            throw failure(422, 'The code is not correct.');
        });

        const pending = management.postRegistration(OPTIONS_URL, {});
        const modal = await nextModal();
        modal.content.querySelector('input').value = '000000';
        press(modal, 'confirm');
        await new Promise((r) => setTimeout(r, 0));

        expect(modal.content.querySelector('[role="status"]').textContent).toBe('The code is not correct.');
        expect(modal.hidden).toBe(false);
        press(modal, 'cancel');
        await expect(pending).rejects.toMatchObject({ name: 'AbortError' });
    });

    it('ends the registration like a cancelled prompt when the dialog is cancelled', async () => {
        respondWith(() => {
            throw forbidden();
        });
        const pending = management.postRegistration(OPTIONS_URL, {});
        press(await nextModal(), 'cancel');
        await expect(pending).rejects.toMatchObject({ name: 'AbortError' });
        expect(requests.map((r) => r.url)).toEqual([OPTIONS_URL]);
    });

    it('does not intercept other failures', async () => {
        const error = failure(500, 'boom');
        respondWith(() => {
            throw error;
        });
        await expect(management.postRegistration(OPTIONS_URL, {})).rejects.toBe(error);
        expect(modals).toHaveLength(0);
    });

    it('does not intercept a 403 that is not the email confirmation', async () => {
        const error = failure(403, 'Forbidden');
        respondWith(() => {
            throw error;
        });
        await expect(management.postRegistration(OPTIONS_URL, {})).rejects.toBe(error);
        expect(modals).toHaveLength(0);
    });

    it('leaves the body of a 403 that is not the email confirmation readable for the caller', async () => {
        // A fetch Response body can be read once; the caller shows the server message afterwards.
        const response = new Response(JSON.stringify({ error: 'X' }), { status: 403 });

        expect(await isEmailConfirmationRequired({ response })).toBe(false);
        expect(await response.json()).toEqual({ error: 'X' });
    });
});
