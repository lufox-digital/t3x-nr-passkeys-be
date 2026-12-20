/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
import { describe, it, expect, beforeEach, vi } from 'vitest';
import {
  creationOptions,
  credentialsApi,
  discoverableFlag,
  initialize,
  MfaPasskey,
} from '../../Resources/Public/JavaScript/MfaPasskey.js';

const bytes = (n) => new Uint8Array([n]).buffer;

function mfaForm(mode, { ttl = '120' } = {}) {
  const options =
    mode === 'setup'
      ? {
          challenge: 'AAAA',
          rp: { name: 'TYPO3', id: 'example.com' },
          user: { id: 'AQID', name: 'editor', displayName: 'Eddie' },
          pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
          excludeCredentials: [{ type: 'public-key', id: 'AQID' }],
        }
      : { challenge: 'AAAA', rpId: 'example.com', allowCredentials: [{ type: 'public-key', id: 'AQID' }] };
  const form = document.createElement('form');
  const container = document.createElement('div');
  container.dataset.nrPasskeyMfa = mode;
  container.dataset.challengeToken = 'ct';
  container.dataset.challengeTtl = ttl;
  container.dataset.options = JSON.stringify(options);
  const names = ['nrPasskeyCredential', 'nrPasskeyChallengeToken'];
  if (mode === 'setup') {
    names.push('nrPasskeyDiscoverable');
  }
  for (const name of names) {
    const input = document.createElement('input');
    input.type = 'hidden';
    input.name = name;
    container.append(input);
  }
  const error = document.createElement('div');
  error.className = 'alert alert-danger d-none';
  error.dataset.nrPasskeyMfaError = '';
  container.append(error);
  const button = document.createElement('button');
  button.type = 'submit';
  form.append(container, button);
  document.body.append(form);
  form.requestSubmit = vi.fn();
  return {
    form,
    container,
    field: (name) => form.querySelector(`input[name="${name}"]`),
    error,
  };
}

function submit(form) {
  const event = new Event('submit', { cancelable: true });
  form.dispatchEvent(event);
  return event;
}

const flush = () => new Promise((resolve) => setTimeout(resolve, 0));

function fakeAttestation(rk) {
  return {
    rawId: bytes(1),
    type: 'public-key',
    response: { clientDataJSON: bytes(2), attestationObject: bytes(3), getTransports: () => ['internal'] },
    getClientExtensionResults: () => (rk === undefined ? {} : { credProps: { rk } }),
  };
}

function fakeAssertion() {
  return {
    rawId: bytes(1),
    type: 'public-key',
    response: { clientDataJSON: bytes(2), authenticatorData: bytes(3), signature: bytes(4), userHandle: null },
  };
}

beforeEach(() => {
  document.body.replaceChildren();
  window.PublicKeyCredential = function () {};
  globalThis.TYPO3 = { lang: {} };
});

describe('MfaPasskey on the setup form', () => {
  it('registers a passkey and posts it through the core form', async () => {
    const { form, container, field } = mfaForm('setup');
    const credentials = { create: vi.fn(async () => fakeAttestation(true)), get: vi.fn() };
    new MfaPasskey(container, { credentials }).initialize();

    const event = submit(form);
    await flush();

    expect(event.defaultPrevented).toBe(true);
    const publicKey = credentials.create.mock.calls[0][0].publicKey;
    expect(publicKey.rp.id).toBe('example.com');
    expect(publicKey.extensions).toEqual({ credProps: true });
    expect(publicKey.excludeCredentials).toHaveLength(1);
    const posted = JSON.parse(field('nrPasskeyCredential').value);
    expect(posted.response.attestationObject).toBe('Aw');
    expect(posted.response.transports).toEqual(['internal']);
    expect(field('nrPasskeyChallengeToken').value).toBe('ct');
    expect(field('nrPasskeyDiscoverable').value).toBe('true');
    expect(form.requestSubmit).toHaveBeenCalledTimes(1);
    expect(credentials.get).not.toHaveBeenCalled();
  });

  it('leaves the discoverable flag empty when the authenticator does not say', async () => {
    const { form, container, field } = mfaForm('setup');
    new MfaPasskey(container, { credentials: { create: vi.fn(async () => fakeAttestation(undefined)) } }).initialize();

    submit(form);
    await flush();

    expect(field('nrPasskeyDiscoverable').value).toBe('');
  });

  it('lets the second submit through to the server', async () => {
    const { form, container, field } = mfaForm('setup');
    const credentials = { create: vi.fn(async () => fakeAttestation(true)) };
    new MfaPasskey(container, { credentials }).initialize();
    submit(form);
    await flush();

    const second = submit(form);

    expect(field('nrPasskeyCredential').value).not.toBe('');
    expect(second.defaultPrevented).toBe(false);
    expect(credentials.create).toHaveBeenCalledTimes(1);
  });
});

describe('MfaPasskey on the challenge form', () => {
  it('asks for a passkey with user verification and posts the assertion', async () => {
    const { form, container, field } = mfaForm('auth');
    const credentials = { get: vi.fn(async () => fakeAssertion()), create: vi.fn() };
    new MfaPasskey(container, { credentials }).initialize();

    submit(form);
    await flush();

    const publicKey = credentials.get.mock.calls[0][0].publicKey;
    expect(publicKey.rpId).toBe('example.com');
    expect(publicKey.userVerification).toBe('required');
    expect(publicKey.allowCredentials).toHaveLength(1);
    const posted = JSON.parse(field('nrPasskeyCredential').value);
    expect(posted.response.signature).toBe('BA');
    expect(field('nrPasskeyChallengeToken').value).toBe('ct');
    expect(form.requestSubmit).toHaveBeenCalledTimes(1);
  });

  it('shows the cancellation message and posts nothing', async () => {
    const { form, container, field, error } = mfaForm('auth');
    const cancelled = Object.assign(new Error('cancelled'), { name: 'NotAllowedError' });
    new MfaPasskey(container, { credentials: { get: vi.fn(async () => Promise.reject(cancelled)) } }).initialize();

    submit(form);
    await flush();

    expect(error.classList.contains('d-none')).toBe(false);
    expect(error.textContent).toContain('cancelled');
    expect(field('nrPasskeyCredential').value).toBe('');
    expect(form.requestSubmit).not.toHaveBeenCalled();
  });

  it('shows the general message for any other failure', async () => {
    const { form, container, error } = mfaForm('auth');
    new MfaPasskey(container, { credentials: { get: vi.fn(async () => Promise.reject(new Error('boom'))) } }).initialize();

    submit(form);
    await flush();

    expect(error.textContent).toContain('could not be used');
  });

  it('loads the page again when the challenge is too old to finish', async () => {
    const { form, container } = mfaForm('auth', { ttl: '120' });
    let now = 1_000;
    const reload = vi.fn();
    const credentials = { get: vi.fn() };
    new MfaPasskey(container, { credentials, now: () => now, reload }).initialize();
    now += 60_001;

    submit(form);
    await flush();

    expect(reload).toHaveBeenCalledTimes(1);
    expect(credentials.get).not.toHaveBeenCalled();
  });

  it('uses the challenge within half its lifetime', async () => {
    const { form, container } = mfaForm('auth', { ttl: '120' });
    let now = 1_000;
    const reload = vi.fn();
    const credentials = { get: vi.fn(async () => fakeAssertion()) };
    new MfaPasskey(container, { credentials, now: () => now, reload }).initialize();
    now += 59_000;

    submit(form);
    await flush();

    expect(reload).not.toHaveBeenCalled();
    expect(credentials.get).toHaveBeenCalledTimes(1);
  });
});

describe('MfaPasskey on the setup form of a user with a passkey', () => {
  it('confirms an existing passkey and registers none', async () => {
    const { form, container, field } = mfaForm('confirm');
    const credentials = { get: vi.fn(async () => fakeAssertion()), create: vi.fn() };
    new MfaPasskey(container, { credentials }).initialize();

    submit(form);
    await flush();

    expect(credentials.get).toHaveBeenCalledTimes(1);
    expect(credentials.create).not.toHaveBeenCalled();
    expect(JSON.parse(field('nrPasskeyCredential').value).response.signature).toBe('BA');
    expect(form.requestSubmit).toHaveBeenCalledTimes(1);
  });
});

describe('MfaPasskey without WebAuthn', () => {
  it('says the browser cannot use passkeys and keeps the form from posting empty fields', () => {
    delete window.PublicKeyCredential;
    const { form, container, error } = mfaForm('auth');
    const credentials = { get: vi.fn() };
    new MfaPasskey(container, { credentials }).initialize();

    const event = submit(form);

    expect(error.classList.contains('d-none')).toBe(false);
    expect(event.defaultPrevented).toBe(true);
    expect(credentials.get).not.toHaveBeenCalled();
  });
});

describe('MfaPasskey on a challenge page without a passkey ceremony', () => {
  it('keeps the form from posting', () => {
    const form = document.createElement('form');
    const container = document.createElement('div');
    container.dataset.nrPasskeyMfa = 'blocked';
    form.append(container);
    document.body.append(form);
    const credentials = { get: vi.fn(), create: vi.fn() };
    new MfaPasskey(container, { credentials }).initialize();

    const event = submit(form);

    expect(event.defaultPrevented).toBe(true);
    expect(credentials.get).not.toHaveBeenCalled();
    expect(credentials.create).not.toHaveBeenCalled();
  });
});

describe('helpers', () => {
  it('reads credProps.rk as a string', () => {
    expect(discoverableFlag(fakeAttestation(false))).toBe('false');
    expect(discoverableFlag({})).toBe('');
  });

  it('prefers the credentials API of the top window', () => {
    const top = { navigator: { credentials: 'top' } };
    const win = { top, navigator: { credentials: 'own' } };
    expect(credentialsApi(win)).toBe('top');
    expect(credentialsApi({ navigator: { credentials: 'own' }, get top() { throw new Error('cross-origin'); } })).toBe('own');
  });
});

describe('creationOptions', () => {
  it('requires user verification whatever the site setting is', () => {
    const publicKey = creationOptions({
      challenge: 'AAAA',
      rp: { name: 'TYPO3', id: 'example.com' },
      user: { id: 'AQID', name: 'editor', displayName: 'Eddie' },
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
      authenticatorSelection: { userVerification: 'discouraged', residentKey: 'preferred' },
    });

    expect(publicKey.authenticatorSelection).toEqual({ userVerification: 'required', residentKey: 'preferred' });
  });
});

describe('MfaPasskey edge cases', () => {
  it('posts through the button the user pressed', async () => {
    const { form, container } = mfaForm('auth');
    const passkey = new MfaPasskey(container, { credentials: { get: vi.fn(async () => fakeAssertion()) } });
    passkey.initialize();
    const button = form.querySelector('button');

    await passkey.run(button);

    expect(form.requestSubmit).toHaveBeenCalledWith(button);
  });

  it('starts no second ceremony while one runs', async () => {
    const { container } = mfaForm('auth');
    const credentials = { get: vi.fn(async () => fakeAssertion()) };
    const passkey = new MfaPasskey(container, { credentials });
    passkey.initialize();
    passkey.busy = true;

    await passkey.run(null);

    expect(credentials.get).not.toHaveBeenCalled();
  });

  it('ignores a container outside a form', () => {
    const container = document.createElement('div');
    document.body.append(container);
    const credentials = { get: vi.fn(), create: vi.fn() };

    new MfaPasskey(container, { credentials }).initialize();

    expect(container.querySelector('[data-nr-passkey-mfa-error]')).toBeNull();
    expect(credentials.get).not.toHaveBeenCalled();
  });

  it('initialize() wires every MFA container of the page', async () => {
    const { form } = mfaForm('auth');
    const credentials = { get: vi.fn(async () => fakeAssertion()) };
    Object.defineProperty(window.navigator, 'credentials', { value: credentials, configurable: true });

    initialize(document);
    submit(form);
    await flush();

    expect(credentials.get).toHaveBeenCalledTimes(1);
  });
});
