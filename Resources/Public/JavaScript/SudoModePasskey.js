/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

/**
 * Confirms TYPO3's sudo-mode dialog with a second factor: a passkey, or the
 * code of an authenticator app.
 *
 * TYPO3 asks for the password before sensitive operations (changing a
 * password, creating an admin, group permissions, MFA). The dialog is the
 * core element <typo3-backend-security-sudo-mode-form>; this module adds the
 * factors the user has set up above its password field and leaves the field in
 * place. A user who signs in through an identity provider may have no password
 * to type there.
 *
 * Flow of a passkey:
 * 1. POST passkeys_sudo_mode_options: the factors of the current user and
 *    assertion options (without any factor nothing is added).
 * 2. navigator.credentials.get() with user verification.
 * 3. POST passkeys_sudo_mode_verify: the server checks the assertion and
 *    returns a single-use token bound to user, session and claim.
 * 4. The token goes into the core form's password field and the core form is
 *    submitted. The core verify endpoint accepts it via SudoModeVerifyEvent,
 *    so redirects, AJAX replays and the modal behave exactly as with a
 *    password.
 *
 * Flow of a code: POST passkeys_sudo_mode_totp, the server checks the code with
 * the core's TOTP provider and returns the same kind of token; then step 4.
 *
 * If anything here fails, the password field still works as before.
 */
import AjaxRequest from '@typo3/core/ajax/ajax-request.js';
import { base64urlToBuffer, bufferToBase64url, bufferToBase64 } from '@netresearch/nr-passkeys-be/Util/Base64.js';

const FORM_ELEMENT = 'typo3-backend-security-sudo-mode-form';
const MARKER = 'nrPasskeySudo';
// The server's challenge lifetime when the backend does not announce one.
const DEFAULT_CHALLENGE_TTL_SECONDS = 120;
const TOTP_INPUT_ID = 'nr-passkeys-sudo-totp-code';

function translate(key, fallback) {
  return window.TYPO3?.lang?.[key] || fallback;
}

/**
 * A challenge older than half the server's lifetime is fetched again before
 * the ceremony starts, so it cannot expire while the user answers the prompt.
 */
function optionsMaxAgeMs() {
  const ttl = Number(window.TYPO3?.settings?.NrPasskeysBe?.challengeTtlSeconds);
  return (Number.isFinite(ttl) && ttl > 0 ? ttl : DEFAULT_CHALLENGE_TTL_SECONDS) * 500;
}

function ajaxUrl(name) {
  return window.TYPO3?.settings?.ajaxUrls?.[name];
}

export function claimIdFromVerifyUri(verifyActionUri) {
  if (!verifyActionUri) {
    return '';
  }
  try {
    return new URL(verifyActionUri, window.location.origin).searchParams.get('claim') || '';
  } catch {
    return '';
  }
}

export function buildPublicKeyOptions(options) {
  const publicKeyOptions = {
    challenge: base64urlToBuffer(options.challenge),
    rpId: options.rpId,
    timeout: options.timeout || 60000,
    userVerification: options.userVerification || 'required',
  };
  if (options.allowCredentials && options.allowCredentials.length > 0) {
    publicKeyOptions.allowCredentials = options.allowCredentials.map((cred) => ({
      type: cred.type,
      id: base64urlToBuffer(cred.id),
      transports: cred.transports || [],
    }));
  }
  return publicKeyOptions;
}

export function encodeAssertion(assertion) {
  return {
    id: bufferToBase64url(assertion.rawId),
    rawId: bufferToBase64(assertion.rawId),
    type: assertion.type,
    response: {
      clientDataJSON: bufferToBase64url(assertion.response.clientDataJSON),
      authenticatorData: bufferToBase64url(assertion.response.authenticatorData),
      signature: bufferToBase64url(assertion.response.signature),
      userHandle: assertion.response.userHandle ? bufferToBase64url(assertion.response.userHandle) : null,
    },
  };
}

function errorMessage(err) {
  if (err?.name === 'NotAllowedError') {
    return translate('js.sudo.error.notAllowed', 'The passkey prompt was cancelled or no matching passkey was found.');
  }
  return translate('js.sudo.error.generic', 'Confirmation with the passkey failed. You can use your password instead.');
}

/** A refused request rejects with the core's AjaxResponse. */
async function totpFailure(err) {
  if (err?.response?.status === 429) {
    return {
      locked: false,
      message: translate('js.sudo.totp.error.tooMany', 'Too many attempts. Wait a few minutes and try again.'),
    };
  }
  let data = null;
  if (err?.response?.status === 403) {
    try {
      data = await err.resolve();
    } catch {
      // The general message below.
    }
  }
  if (data?.locked === true) {
    return {
      locked: true,
      message: translate(
        'js.sudo.totp.error.locked',
        'The authenticator app can no longer confirm this dialog. TYPO3 locks it after three wrong codes in a row. Confirm with another method, or ask an administrator.',
      ),
    };
  }
  if (data?.locked === false) {
    return {
      locked: false,
      message: translate(
        'js.sudo.totp.error.wrong',
        'The code is wrong or has expired. After three wrong codes in a row TYPO3 locks the authenticator app, also for the login.',
      ),
    };
  }
  return {
    locked: false,
    message: translate('js.sudo.totp.error.generic', 'The code could not be checked. Try again or use your password.'),
  };
}

export class SudoModePasskey {
  options = null;
  optionsFetchedAt = 0;
  busy = false;
  container = null;
  totp = null;

  constructor(formElement, credentialsApi) {
    this.formElement = formElement;
    this.credentialsApi = credentialsApi;
  }

  async initialize() {
    if (this.formElement.hasFatalError) {
      return;
    }
    if (!ajaxUrl('passkeys_sudo_mode_options') || !ajaxUrl('passkeys_sudo_mode_verify')) {
      return;
    }
    if (claimIdFromVerifyUri(this.formElement.verifyActionUri) === '') {
      return;
    }
    let data;
    try {
      data = await this.fetchOptions();
    } catch {
      return;
    }
    const factors = {
      passkey: data?.available === true && !!window.PublicKeyCredential && !!this.credentialsApi,
      totp: data?.totp === true && !!ajaxUrl('passkeys_sudo_mode_totp'),
    };
    if (!factors.passkey && !factors.totp) {
      return;
    }
    this.render(factors);
    this.sync();
  }

  async fetchOptions() {
    const response = await new AjaxRequest(ajaxUrl('passkeys_sudo_mode_options')).post({});
    const data = await response.resolve();
    if (data?.available === true) {
      this.options = data;
      this.optionsFetchedAt = Date.now();
    } else {
      // No passkey left (or none at all): never fall back to older options.
      this.options = null;
    }
    return data;
  }

  render(factors) {
    const form = this.formElement.querySelector('form');
    if (!form) {
      return;
    }
    const container = document.createElement('div');
    container.className = 'nr-passkeys-sudo mb-3';

    if (factors.passkey) {
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'btn btn-primary w-100';
      button.textContent = translate('js.sudo.button', 'Confirm with passkey');
      button.addEventListener('click', () => this.confirm(button));
      container.append(button);
      this.button = button;
    }
    if (factors.totp) {
      this.totp = this.createTotp(factors.passkey);
      container.append(this.totp.element);
    }

    const error = document.createElement('div');
    error.className = 'alert alert-danger mt-2 d-none';
    error.setAttribute('role', 'alert');

    const divider = document.createElement('p');
    divider.className = 'text-body-secondary text-center small mt-3 mb-0';
    divider.textContent = translate('js.sudo.or', 'or confirm with your password');

    container.append(error, divider);
    form.parentNode.insertBefore(container, form);
    this.container = container;
    this.error = error;

    // The button in the footer of the dialog submits the core form, whose
    // password field is required. With a code and no password it means the code,
    // except in install tool password mode, where the code field is hidden.
    form.querySelector('input[type=password]')?.addEventListener('invalid', (event) => {
      if (this.formElement.useInstallToolPassword !== true && this.totp && this.totp.input.value.trim() !== '') {
        event.preventDefault();
        void this.confirmTotp();
      }
    });
  }

  createTotp(belowPasskey) {
    const element = document.createElement('div');
    element.className = `nr-passkeys-sudo-totp${belowPasskey ? ' mt-3' : ''}`;

    const label = document.createElement('label');
    label.className = 'form-label';
    label.htmlFor = TOTP_INPUT_ID;
    label.textContent = translate('js.sudo.totp.label', 'Code from your authenticator app');

    const input = document.createElement('input');
    input.type = 'text';
    input.id = TOTP_INPUT_ID;
    input.className = 'form-control';
    input.inputMode = 'numeric';
    input.autocomplete = 'one-time-code';
    // Not inside a form of its own: the core looks for the one in the dialog.
    input.addEventListener('keydown', (event) => {
      if (event.key === 'Enter') {
        event.preventDefault();
        void this.confirmTotp();
      }
    });

    const button = document.createElement('button');
    button.type = 'button';
    button.className = `btn ${belowPasskey ? 'btn-default' : 'btn-primary'}`;
    button.textContent = translate('js.sudo.totp.button', 'Confirm with code');
    button.addEventListener('click', () => this.confirmTotp());

    const group = document.createElement('div');
    group.className = 'input-group';
    group.append(input, button);
    element.append(label, group);
    return { element, input, button };
  }

  /** Hidden while the dialog is in install tool password mode. */
  sync() {
    if (this.container) {
      this.container.classList.toggle('d-none', this.formElement.useInstallToolPassword === true);
    }
  }

  showError(message) {
    this.error.textContent = message;
    this.error.classList.remove('d-none');
  }

  submitToken(data) {
    if (!data || typeof data.token !== 'string') {
      throw new Error('no token');
    }
    // The dialog changed to install tool password mode while the server
    // answered: the field now belongs to that password.
    if (this.formElement.useInstallToolPassword === true) {
      return;
    }

    const form = this.formElement.querySelector('form');
    const password = this.formElement.querySelector('input[type=password]');
    if (!form || !password) {
      throw new Error('form not found');
    }
    password.value = data.token;
    form.requestSubmit();
    // The core form reads the field while it handles the submit event. A
    // token left there would be resubmitted as a password after a refusal.
    password.value = '';
  }

  async confirmTotp() {
    if (this.busy) {
      return;
    }
    const { element, input, button } = this.totp;
    const code = input.value.replace(/\s/g, '');
    if (!/^\d{6}$/.test(code)) {
      this.showError(translate('js.sudo.totp.error.format', 'Enter the six digits your authenticator app shows.'));
      input.focus();
      return;
    }
    this.busy = true;
    button.disabled = true;
    this.error.classList.add('d-none');
    try {
      const response = await new AjaxRequest(ajaxUrl('passkeys_sudo_mode_totp')).post(
        { claim: claimIdFromVerifyUri(this.formElement.verifyActionUri), code },
        { headers: { 'Content-Type': 'application/json' } },
      );
      const data = await response.resolve();
      input.value = '';
      this.submitToken(data);
    } catch (err) {
      const failure = await totpFailure(err);
      input.value = '';
      this.showError(failure.message);
      if (failure.locked) {
        element.remove();
        (this.button ?? this.formElement.querySelector('input[type=password]'))?.focus();
      } else {
        input.focus();
      }
    } finally {
      this.busy = false;
      button.disabled = false;
    }
  }

  async confirm(button) {
    if (this.busy) {
      return;
    }
    this.busy = true;
    button.disabled = true;
    this.error.classList.add('d-none');
    try {
      if (this.options === null || Date.now() - this.optionsFetchedAt > optionsMaxAgeMs()) {
        await this.fetchOptions();
      }
      const options = this.options;
      // Each challenge is single-use, whatever happens next.
      this.options = null;
      if (!options) {
        throw new Error('no options');
      }

      const assertion = await this.credentialsApi.get({ publicKey: buildPublicKeyOptions(options.options) });
      const response = await new AjaxRequest(ajaxUrl('passkeys_sudo_mode_verify')).post(
        {
          claim: claimIdFromVerifyUri(this.formElement.verifyActionUri),
          challengeToken: options.challengeToken,
          credential: encodeAssertion(assertion),
        },
        { headers: { 'Content-Type': 'application/json' } },
      );
      const data = await response.resolve();
      this.submitToken(data);
    } catch (err) {
      this.showError(errorMessage(err));
    } finally {
      this.busy = false;
      button.disabled = false;
    }
  }
}

function credentialsApi() {
  try {
    if (window.top && window.top !== window && window.top.navigator?.credentials) {
      return window.top.navigator.credentials;
    }
  } catch {
    // Cross-origin parent: use our own window.
  }
  return navigator.credentials;
}

/**
 * The form element renders into its own light DOM, but the modal around it
 * may not be in the light DOM of the page. Hooking the element's Lit update
 * finds every instance, wherever it is attached.
 */
export function attach(ElementClass) {
  if (!ElementClass || ElementClass.prototype[MARKER]) {
    return;
  }
  const original = ElementClass.prototype.updated;
  ElementClass.prototype[MARKER] = true;
  ElementClass.prototype.updated = function (changed) {
    if (typeof original === 'function') {
      original.call(this, changed);
    }
    // Whatever goes wrong here must not break the core dialog: the password
    // field has to keep working.
    try {
      if (!this[MARKER + 'Instance']) {
        this[MARKER + 'Instance'] = new SudoModePasskey(this, credentialsApi());
        this[MARKER + 'Instance'].initialize().catch(() => {});
      } else {
        this[MARKER + 'Instance'].sync();
      }
    } catch {
      // Password only.
    }
  };
}

if (window.customElements) {
  window.customElements
    .whenDefined(FORM_ELEMENT)
    .then(() => attach(window.customElements.get(FORM_ELEMENT)))
    .catch(() => {
      // Without the hook the dialog keeps its password field only.
    });
}
