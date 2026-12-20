/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

/**
 * Passkey ceremony inside the core MFA forms (setup, challenge, MFA module).
 *
 * While MFA is pending the core answers AJAX routes with 401, so the
 * provider renders its options and challenge token into the page. This
 * module waits for the core form to be submitted, runs the WebAuthn
 * ceremony, writes the browser's answer into the provider's hidden fields
 * and submits the form again. The core controller then hands the fields to
 * PasskeyMfaProvider::activate() or ::verify().
 *
 * A challenge is single-use and expires. Options older than half its
 * lifetime are not used: the page is loaded again, which renders new ones.
 *
 * The core MFA controller logs the user off when the challenge form posts no
 * passkey answer. Where no ceremony can run (container mode "blocked", or a
 * browser without WebAuthn) the module therefore keeps the form from posting,
 * so the user stays on the page with the notice and can choose another
 * method.
 */
import { base64urlToBuffer, bufferToBase64url, bufferToBase64 } from '@netresearch/nr-passkeys-be/Util/Base64.js';

const SELECTOR = '[data-nr-passkey-mfa]';
const FIELD_CREDENTIAL = 'nrPasskeyCredential';
const FIELD_CHALLENGE_TOKEN = 'nrPasskeyChallengeToken';
const FIELD_DISCOVERABLE = 'nrPasskeyDiscoverable';
const DEFAULT_CHALLENGE_TTL_SECONDS = 120;

function translate(key, fallback) {
  return window.TYPO3?.lang?.[key] || fallback;
}

export function credentialsApi(win = window) {
  try {
    if (win.top && win.top !== win && win.top.navigator?.credentials) {
      return win.top.navigator.credentials;
    }
  } catch {
    // Cross-origin parent: use our own window.
  }
  return win.navigator?.credentials;
}

function descriptors(list) {
  return (list || []).map((cred) => ({
    type: cred.type,
    id: base64urlToBuffer(cred.id),
    transports: cred.transports || [],
  }));
}

export function creationOptions(options) {
  const publicKey = {
    challenge: base64urlToBuffer(options.challenge),
    rp: { name: options.rp.name, id: options.rp.id },
    user: {
      id: base64urlToBuffer(options.user.id),
      name: options.user.name,
      displayName: options.user.displayName,
    },
    pubKeyCredParams: options.pubKeyCredParams.map((p) => ({ type: p.type, alg: p.alg })),
    timeout: options.timeout || 60000,
    attestation: options.attestation || 'none',
    // The MFA challenge always requires user verification, and the server
    // refuses a new passkey without it, so ask for it whatever the site
    // setting is.
    authenticatorSelection: { ...(options.authenticatorSelection || {}), userVerification: 'required' },
    extensions: { credProps: true },
  };
  if (options.excludeCredentials?.length) {
    publicKey.excludeCredentials = descriptors(options.excludeCredentials);
  }
  return publicKey;
}

export function requestOptions(options) {
  const publicKey = {
    challenge: base64urlToBuffer(options.challenge),
    rpId: options.rpId,
    timeout: options.timeout || 60000,
    userVerification: options.userVerification || 'required',
  };
  if (options.allowCredentials?.length) {
    publicKey.allowCredentials = descriptors(options.allowCredentials);
  }
  return publicKey;
}

export function encodeAttestation(credential) {
  const encoded = {
    id: bufferToBase64url(credential.rawId),
    rawId: bufferToBase64(credential.rawId),
    type: credential.type,
    response: {
      clientDataJSON: bufferToBase64url(credential.response.clientDataJSON),
      attestationObject: bufferToBase64url(credential.response.attestationObject),
    },
  };
  if (typeof credential.response.getTransports === 'function') {
    encoded.response.transports = credential.response.getTransports();
  }
  return encoded;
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

/**
 * credProps.rk as the string the provider reads: "true", "false", or ""
 * when the authenticator did not say.
 */
export function discoverableFlag(credential) {
  if (typeof credential.getClientExtensionResults !== 'function') {
    return '';
  }
  const rk = credential.getClientExtensionResults()?.credProps?.rk;
  return typeof rk === 'boolean' ? String(rk) : '';
}

export class MfaPasskey {
  busy = false;

  constructor(container, { credentials, now = () => Date.now(), reload = () => window.location.reload() } = {}) {
    this.container = container;
    this.form = container.closest('form');
    this.mode = container.dataset.nrPasskeyMfa;
    this.credentials = credentials;
    this.now = now;
    this.reload = reload;
    this.renderedAt = now();
    const ttl = Number(container.dataset.challengeTtl);
    this.maxAgeMs = (Number.isFinite(ttl) && ttl > 0 ? ttl : DEFAULT_CHALLENGE_TTL_SECONDS) * 500;
    this.error = container.querySelector('[data-nr-passkey-mfa-error]');
  }

  field(name) {
    return this.form?.querySelector(`input[name="${name}"]`) || null;
  }

  initialize() {
    if (!this.form) {
      return;
    }
    if (this.mode === 'blocked') {
      this.blockSubmit();
      return;
    }
    if (!window.PublicKeyCredential || !this.credentials) {
      this.showError(translate('js.mfa.error.unsupported', 'This browser does not support passkeys. Choose another method.'));
      this.blockSubmit();
      return;
    }
    this.form.addEventListener('submit', (event) => this.onSubmit(event));
  }

  blockSubmit() {
    this.form.addEventListener('submit', (event) => event.preventDefault());
  }

  onSubmit(event) {
    const credential = this.field(FIELD_CREDENTIAL);
    if (!credential || credential.value !== '') {
      // The ceremony has filled the field: let the core form post it.
      return;
    }
    event.preventDefault();
    void this.run(event.submitter || null);
  }

  async run(submitter) {
    if (this.busy) {
      return;
    }
    if (this.now() - this.renderedAt > this.maxAgeMs) {
      // Too old to finish before the challenge expires.
      this.reload();
      return;
    }
    this.busy = true;
    this.hideError();
    try {
      const options = JSON.parse(this.container.dataset.options || '{}');
      let value;
      let discoverable = '';
      if (this.mode === 'setup') {
        const created = await this.credentials.create({ publicKey: creationOptions(options) });
        value = encodeAttestation(created);
        discoverable = discoverableFlag(created);
      } else {
        const assertion = await this.credentials.get({ publicKey: requestOptions(options) });
        value = encodeAssertion(assertion);
      }
      this.field(FIELD_CREDENTIAL).value = JSON.stringify(value);
      this.field(FIELD_CHALLENGE_TOKEN).value = this.container.dataset.challengeToken || '';
      const flag = this.field(FIELD_DISCOVERABLE);
      if (flag) {
        flag.value = discoverable;
      }
      // The challenge is used up whatever the server answers.
      this.renderedAt = -Infinity;
      if (submitter) {
        this.form.requestSubmit(submitter);
      } else {
        this.form.requestSubmit();
      }
    } catch (err) {
      this.showError(
        err?.name === 'NotAllowedError'
          ? translate('js.mfa.error.notAllowed', 'The passkey prompt was cancelled or no matching passkey was found. Select the button to try again.')
          : translate('js.mfa.error.generic', 'The passkey could not be used. Select the button to try again.'),
      );
    } finally {
      this.busy = false;
    }
  }

  showError(message) {
    if (this.error) {
      this.error.textContent = message;
      this.error.classList.remove('d-none');
    }
  }

  hideError() {
    this.error?.classList.add('d-none');
  }
}

export function initialize(root = document) {
  root.querySelectorAll(SELECTOR).forEach((container) => {
    new MfaPasskey(container, { credentials: credentialsApi() }).initialize();
  });
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', () => initialize());
} else {
  initialize();
}
