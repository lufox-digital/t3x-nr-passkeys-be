/**
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

import AjaxRequest from '@typo3/core/ajax/ajax-request.js';
import Modal from '@typo3/backend/modal.js';
import { SeverityEnum } from '@typo3/backend/enum/severity.js';

/**
 * Whether an error thrown by AjaxRequest is the 403 the server answers while the
 * email address of the account is not confirmed yet.
 *
 * @param {*} error
 * @returns {Promise<boolean>}
 */
export async function isEmailConfirmationRequired(error) {
  if (error?.response?.status !== 403 || typeof error.response.json !== 'function') {
    return false;
  }
  try {
    // A clone: the caller reads the body of a failure that is not ours again.
    const body = await error.response.clone().json();
    return body?.emailConfirmationRequired === true;
  } catch (e) {
    // The body is not JSON, so it is not the 403 of the email confirmation.
    return false;
  }
}

/**
 * Message of a failed send or verify request; the server words it in the
 * language of the backend user.
 *
 * @param {*} error
 * @param {string} fallback
 * @returns {Promise<string>}
 */
async function errorMessage(error, fallback) {
  if (typeof error?.response?.json === 'function') {
    try {
      const body = await error.response.json();
      if (typeof body?.error === 'string' && body.error !== '') {
        return body.error;
      }
    } catch (e) {
      // Not JSON: the fallback is shown.
    }
  }
  return fallback;
}

/**
 * Asks for the emailed code in a dialog: one button sends the code, a field and
 * a second button check it. Resolves true once the server accepted the code and
 * false when the dialog is closed without it.
 *
 * @param {string} url Route of the send and verify requests
 * @param {(key: string, fallback: string) => string} translate
 * @returns {Promise<boolean>}
 */
export function confirmEmailAddress(url, translate) {
  return new Promise((resolve) => {
    const content = document.createElement('div');

    const intro = document.createElement('p');
    intro.textContent = translate(
      'js.emailConfirmation.intro',
      'Before a second factor is set up, a code is sent to the email address of your account. Enter the code to continue.',
    );
    content.appendChild(intro);

    const status = document.createElement('p');
    status.setAttribute('role', 'status');
    content.appendChild(status);

    const label = document.createElement('label');
    label.setAttribute('for', 'nr-passkeys-be-email-code');
    label.textContent = translate('js.emailConfirmation.code', 'Code');
    content.appendChild(label);

    const input = document.createElement('input');
    input.type = 'text';
    input.id = 'nr-passkeys-be-email-code';
    input.className = 'form-control';
    input.maxLength = 6;
    input.inputMode = 'numeric';
    input.autocomplete = 'one-time-code';
    content.appendChild(input);

    let confirmed = false;
    let sent = false;

    const show = (text, isError) => {
      status.textContent = text;
      status.className = isError ? 'text-danger' : 'text-muted';
    };

    const post = async (body) => {
      const response = await new AjaxRequest(url).post(body);
      return response.resolve();
    };

    const modal = Modal.show(
      translate('js.emailConfirmation.title', 'Confirm your email address'),
      content,
      SeverityEnum.info,
      [
        {
          text: translate('js.button.cancel', 'Cancel'),
          btnClass: 'btn-default',
          name: 'cancel',
          trigger: (event, dialog) => {
            dialog.hideModal();
            resolve(false);
          },
        },
        {
          text: translate('js.emailConfirmation.send', 'Send code'),
          btnClass: 'btn-default',
          name: 'send',
          trigger: async (event, dialog) => {
            try {
              await post({ step: 'send' });
              sent = true;
              show(translate('js.emailConfirmation.sent', 'A code was sent to the email address of your account. It is valid for 10 minutes.'), false);
              input.focus();
            } catch (error) {
              show(await errorMessage(error, translate('js.emailConfirmation.failed', 'The code could not be sent.')), true);
            }
          },
        },
        {
          text: translate('js.emailConfirmation.confirm', 'Confirm'),
          btnClass: 'btn-primary',
          active: true,
          name: 'confirm',
          trigger: async (event, dialog) => {
            if (!sent && input.value.trim() === '') {
              show(translate('js.emailConfirmation.requestFirst', 'Request a code first.'), true);
              return;
            }
            try {
              await post({ step: 'verify', code: input.value.trim() });
              confirmed = true;
              dialog.hideModal();
              resolve(true);
            } catch (error) {
              show(await errorMessage(error, translate('js.emailConfirmation.wrong', 'The code is not correct.')), true);
            }
          },
        },
      ],
    );

    if (modal && typeof modal.addEventListener === 'function') {
      modal.addEventListener('typo3-modal-hidden', () => {
        if (!confirmed) {
          resolve(false);
        }
      });
    }
  });
}
