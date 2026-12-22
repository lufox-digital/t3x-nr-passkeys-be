/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
import { describe, it, expect, beforeEach, vi } from 'vitest';
import { requests, respondWith, resetRequests } from '@typo3/core/ajax/ajax-request.js';
import {
  attach,
  claimIdFromVerifyUri,
  SudoModePasskey,
} from '../../Resources/Public/JavaScript/SudoModePasskey.js';

/** Answers each request from (url, body), as the server would. */
function answer(fn) {
  respondWith((request) => fn(request.url, request.body));
}

const VERIFY_URI = '/typo3/ajax/sudo-mode/verify?claim=claim-1&hash=abc';

function sudoForm({ installTool = false, fatal = false } = {}) {
  const element = document.createElement('div');
  element.verifyActionUri = VERIFY_URI;
  element.useInstallToolPassword = installTool;
  element.hasFatalError = fatal;
  element.innerHTML = '<div><p>Explanation</p><form id="verify-sudo-mode"><input type="password" id="password" required></form></div>';
  document.body.append(element);
  const form = element.querySelector('form');
  form.requestSubmit = vi.fn();
  return { element, form, password: element.querySelector('input') };
}

const OPTIONS = {
  available: true,
  challengeToken: 'ct',
  options: { challenge: 'AAAA', rpId: 'example.com', allowCredentials: [{ type: 'public-key', id: 'AQID' }] },
};

function fakeAssertion() {
  const bytes = (n) => new Uint8Array([n]).buffer;
  return {
    rawId: bytes(1),
    type: 'public-key',
    response: { clientDataJSON: bytes(2), authenticatorData: bytes(3), signature: bytes(4), userHandle: null },
  };
}

beforeEach(() => {
  document.body.innerHTML = '';
  resetRequests();
  window.PublicKeyCredential = function () {};
  globalThis.TYPO3 = {
    lang: {},
    settings: { ajaxUrls: { passkeys_sudo_mode_options: '/options', passkeys_sudo_mode_verify: '/verify' } },
  };
});

describe('claimIdFromVerifyUri', () => {
  it('reads the claim from the core verify URI', () => {
    expect(claimIdFromVerifyUri(VERIFY_URI)).toBe('claim-1');
  });
  it('is empty without a claim', () => {
    expect(claimIdFromVerifyUri('/typo3/ajax/sudo-mode/verify')).toBe('');
    expect(claimIdFromVerifyUri(undefined)).toBe('');
  });
});

describe('SudoModePasskey', () => {
  it('adds nothing for a user without a passkey', async () => {
    answer(async () => ({ available: false }));
    const { element } = sudoForm();

    await new SudoModePasskey(element, { get: vi.fn() }).initialize();

    expect(element.querySelector('.nr-passkeys-sudo')).toBeNull();
  });

  it('adds the button above the password form and keeps the field', async () => {
    answer(async () => OPTIONS);
    const { element, password } = sudoForm();

    await new SudoModePasskey(element, { get: vi.fn() }).initialize();

    const container = element.querySelector('.nr-passkeys-sudo');
    expect(container).not.toBeNull();
    expect(container.nextElementSibling.tagName).toBe('FORM');
    expect(password.isConnected).toBe(true);
  });

  it('asks nothing when the dialog already failed', async () => {
    const handler = vi.fn(async () => OPTIONS);
    answer(handler);
    const { element } = sudoForm({ fatal: true });

    await new SudoModePasskey(element, { get: vi.fn() }).initialize();

    expect(handler).not.toHaveBeenCalled();
  });

  it('hides the button in install tool password mode', async () => {
    answer(async () => OPTIONS);
    const { element } = sudoForm({ installTool: true });

    await new SudoModePasskey(element, { get: vi.fn() }).initialize();

    expect(element.querySelector('.nr-passkeys-sudo').classList.contains('d-none')).toBe(true);
  });

  it('submits the server token through the core form', async () => {
    answer(async (url) => (url === '/options' ? OPTIONS : { token: 'nrpk-sudo:t' }));
    const credentials = { get: vi.fn(async () => fakeAssertion()) };
    const { element, form, password } = sudoForm();
    const submitted = [];
    form.requestSubmit.mockImplementation(() => submitted.push(password.value));
    const subject = new SudoModePasskey(element, credentials);
    await subject.initialize();

    await subject.confirm(subject.button);

    const verify = requests.find((request) => request.url === '/verify');
    expect(verify.body.claim).toBe('claim-1');
    expect(verify.body.challengeToken).toBe('ct');
    expect(credentials.get.mock.calls[0][0].publicKey.userVerification).toBe('required');
    expect(submitted).toEqual(['nrpk-sudo:t']);
    expect(password.value).toBe('');
  });

  it('leaves the field alone when the dialog changed to install tool password mode meanwhile', async () => {
    answer(async (url) => (url === '/options' ? OPTIONS : { token: 'nrpk-sudo:t' }));
    const { element, form, password } = sudoForm();
    const subject = new SudoModePasskey(element, { get: vi.fn(async () => fakeAssertion()) });
    await subject.initialize();

    const confirmation = subject.confirm(subject.button);
    element.useInstallToolPassword = true;
    password.value = 'typed';
    await confirmation;

    expect(requests.some((request) => request.url === '/verify')).toBe(true);
    expect(form.requestSubmit).not.toHaveBeenCalled();
    expect(password.value).toBe('typed');
  });

  it('shows an error and leaves the password field alone when the passkey prompt is cancelled', async () => {
    answer(async () => OPTIONS);
    const err = new Error('cancelled');
    err.name = 'NotAllowedError';
    const { element, form, password } = sudoForm();
    const subject = new SudoModePasskey(element, { get: vi.fn(async () => { throw err; }) });
    await subject.initialize();

    await subject.confirm(subject.button);

    expect(subject.error.classList.contains('d-none')).toBe(false);
    expect(password.value).toBe('');
    expect(form.requestSubmit).not.toHaveBeenCalled();
    expect(subject.button.disabled).toBe(false);
  });

  it('never reuses a challenge after an attempt', async () => {
    let optionCalls = 0;
    answer(async (url) => {
      if (url === '/options') {
        optionCalls++;
        return OPTIONS;
      }
      throw new Error('403');
    });
    const { element } = sudoForm();
    const subject = new SudoModePasskey(element, { get: vi.fn(async () => fakeAssertion()) });
    await subject.initialize();

    await subject.confirm(subject.button);
    await subject.confirm(subject.button);

    expect(optionCalls).toBe(2);
  });
});

describe('attach', () => {
  it('hooks every instance of the element once', async () => {
    answer(async () => ({ available: false }));
    const calls = [];
    class FakeForm {
      updated(changed) {
        calls.push(changed);
      }
    }
    attach(FakeForm);
    attach(FakeForm);

    const instance = new FakeForm();
    instance.verifyActionUri = VERIFY_URI;
    instance.querySelector = () => null;
    instance.updated('a');
    instance.updated('b');

    expect(calls).toEqual(['a', 'b']);
    expect(instance.nrPasskeySudoInstance).toBeInstanceOf(SudoModePasskey);
  });
});

describe('attach when something breaks', () => {
  it('keeps the core update running', () => {
    const calls = [];
    class BrokenForm {
      updated(changed) {
        calls.push(changed);
      }
      get verifyActionUri() {
        throw new Error('boom');
      }
    }
    attach(BrokenForm);

    const instance = new BrokenForm();
    expect(() => instance.updated('a')).not.toThrow();
    expect(calls).toEqual(['a']);
  });
});

describe('SudoModePasskey stays out of the way', () => {
  it('asks nothing when the AJAX routes are not registered', async () => {
    const handler = vi.fn(async () => OPTIONS);
    answer(handler);
    delete globalThis.TYPO3.settings.ajaxUrls.passkeys_sudo_mode_verify;
    const { element } = sudoForm();

    await new SudoModePasskey(element, { get: vi.fn() }).initialize();

    expect(handler).not.toHaveBeenCalled();
    expect(element.querySelector('.nr-passkeys-sudo')).toBeNull();
  });

  it('asks nothing when the verify URI carries no claim', async () => {
    const handler = vi.fn(async () => OPTIONS);
    answer(handler);
    const { element } = sudoForm();
    element.verifyActionUri = 'http://[';

    await new SudoModePasskey(element, { get: vi.fn() }).initialize();

    expect(handler).not.toHaveBeenCalled();
  });

  it('adds nothing when the options request fails', async () => {
    answer(async () => {
      throw new Error('500');
    });
    const { element } = sudoForm();

    await new SudoModePasskey(element, { get: vi.fn() }).initialize();

    expect(element.querySelector('.nr-passkeys-sudo')).toBeNull();
  });

  it('adds nothing when the dialog has no form', async () => {
    answer(async () => OPTIONS);
    const { element, form } = sudoForm();
    form.remove();

    await new SudoModePasskey(element, { get: vi.fn() }).initialize();

    expect(element.querySelector('.nr-passkeys-sudo')).toBeNull();
  });
});

describe('SudoModePasskey confirmation failures', () => {
  async function ready(handler, credentials = { get: vi.fn(async () => fakeAssertion()) }) {
    answer(handler);
    const parts = sudoForm();
    const subject = new SudoModePasskey(parts.element, credentials);
    await subject.initialize();
    return { ...parts, subject, credentials };
  }

  it('starts the confirmation from the button', async () => {
    const { subject, credentials } = await ready(async (url) => (url === '/options' ? OPTIONS : { token: 't' }));

    subject.button.click();
    await vi.waitFor(() => expect(credentials.get).toHaveBeenCalledTimes(1));
  });

  it('ignores a second click while the first is running', async () => {
    let release;
    const credentials = {
      get: vi.fn(
        () =>
          new Promise((resolve) => {
            release = () => resolve(fakeAssertion());
          }),
      ),
    };
    const { subject } = await ready(async (url) => (url === '/options' ? OPTIONS : { token: 't' }), credentials);

    const first = subject.confirm(subject.button);
    await vi.waitFor(() => expect(credentials.get).toHaveBeenCalledTimes(1));
    await subject.confirm(subject.button);
    release();
    await first;

    expect(credentials.get).toHaveBeenCalledTimes(1);
  });

  it('shows an error when no new challenge is available', async () => {
    let calls = 0;
    const { subject, credentials, form } = await ready(async () => (++calls === 1 ? OPTIONS : { available: false }));
    subject.options = null;

    await subject.confirm(subject.button);

    expect(credentials.get).not.toHaveBeenCalled();
    expect(subject.error.classList.contains('d-none')).toBe(false);
    expect(form.requestSubmit).not.toHaveBeenCalled();
  });

  it('submits nothing when the server returns no token', async () => {
    const { subject, form, password } = await ready(async (url) => (url === '/options' ? OPTIONS : { error: 'x' }));

    await subject.confirm(subject.button);

    expect(form.requestSubmit).not.toHaveBeenCalled();
    expect(password.value).toBe('');
    expect(subject.error.classList.contains('d-none')).toBe(false);
  });

  it('shows an error when the core form is gone', async () => {
    const { subject, form } = await ready(async (url) => (url === '/options' ? OPTIONS : { token: 't' }));
    form.remove();

    await subject.confirm(subject.button);

    expect(form.requestSubmit).not.toHaveBeenCalled();
    expect(subject.error.classList.contains('d-none')).toBe(false);
  });
});

describe('module start', () => {
  it('hooks the core element once it is defined', async () => {
    class CoreForm extends HTMLElement {
      updated() {}
    }
    window.customElements.define('typo3-backend-security-sudo-mode-form', CoreForm);

    await vi.waitFor(() => expect(CoreForm.prototype.nrPasskeySudo).toBe(true));
  });
});

describe('SudoModePasskey challenge lifetime', () => {
  async function confirmAfter(ms, ttlSeconds) {
    if (ttlSeconds !== undefined) {
      globalThis.TYPO3.settings.NrPasskeysBe = { challengeTtlSeconds: ttlSeconds };
    }
    let optionCalls = 0;
    answer(async (url) => {
      if (url === '/options') {
        optionCalls++;
        return OPTIONS;
      }
      return { token: 't' };
    });
    const now = vi.spyOn(Date, 'now').mockReturnValue(1_000_000);
    try {
      const { element } = sudoForm();
      const subject = new SudoModePasskey(element, { get: vi.fn(async () => fakeAssertion()) });
      await subject.initialize();
      now.mockReturnValue(1_000_000 + ms);
      await subject.confirm(subject.button);
    } finally {
      now.mockRestore();
    }
    return optionCalls;
  }

  it('fetches a new challenge before a short server lifetime runs out', async () => {
    // 30 s on the server: a challenge fetched 20 s ago may expire during the ceremony.
    expect(await confirmAfter(20_000, 30)).toBe(2);
  });

  it('reuses a challenge that is still young enough', async () => {
    expect(await confirmAfter(10_000, 30)).toBe(1);
  });

  it('stops when the refreshed options say the passkey is no longer available', async () => {
    let available = true;
    answer(async (url) => (url === '/options' ? (available ? OPTIONS : { available: false }) : { token: 't' }));
    const get = vi.fn(async () => fakeAssertion());
    const now = vi.spyOn(Date, 'now').mockReturnValue(1_000_000);
    try {
      const { element, form } = sudoForm();
      const subject = new SudoModePasskey(element, { get });
      await subject.initialize();
      // The last passkey was removed after the dialog opened.
      available = false;
      now.mockReturnValue(1_000_000 + 70_000);
      await subject.confirm(subject.button);

      expect(get).not.toHaveBeenCalled();
      expect(form.requestSubmit).not.toHaveBeenCalled();
      expect(subject.error.classList.contains('d-none')).toBe(false);
    } finally {
      now.mockRestore();
    }
  });

  it('keeps the challenge for half of the default lifetime without a setting', async () => {
    expect(await confirmAfter(50_000)).toBe(1);
    expect(await confirmAfter(70_000)).toBe(2);
  });
});

describe('SudoModePasskey with an authenticator app', () => {
  /** A rejected AjaxRequest: the core throws an AjaxResponse. */
  function refusal(status, data) {
    return { response: { status }, resolve: async () => data };
  }

  async function ready(onTotp, options = { available: false, totp: true }, credentials = { get: vi.fn() }) {
    globalThis.TYPO3.settings.ajaxUrls.passkeys_sudo_mode_totp = '/totp';
    answer(async (url, body) => (url === '/totp' ? onTotp(body) : options));
    const parts = sudoForm();
    const submitted = [];
    parts.form.requestSubmit.mockImplementation(() => submitted.push(parts.password.value));
    const subject = new SudoModePasskey(parts.element, credentials);
    await subject.initialize();
    return {
      ...parts,
      subject,
      submitted,
      code: parts.element.querySelector('.nr-passkeys-sudo-totp input'),
      send: parts.element.querySelector('.nr-passkeys-sudo-totp button'),
    };
  }

  const totpRequests = () => requests.filter((request) => request.url === '/totp');

  it('offers a labelled code field without a passkey button', async () => {
    const { element, code } = await ready(async () => ({ token: 't' }));

    expect(element.querySelectorAll('.nr-passkeys-sudo button')).toHaveLength(1);
    expect(element.querySelector(`label[for="${code.id}"]`)).not.toBeNull();
    expect(code.autocomplete).toBe('one-time-code');
    expect(code.inputMode).toBe('numeric');
  });

  it('offers the code field in a browser without WebAuthn', async () => {
    delete window.PublicKeyCredential;
    const { element, code } = await ready(async () => ({ token: 't' }), { ...OPTIONS, totp: true });

    expect(code).not.toBeNull();
    expect(element.querySelectorAll('.nr-passkeys-sudo button')).toHaveLength(1);
  });

  it('offers both to a user who has both', async () => {
    const { subject, code } = await ready(async () => ({ token: 't' }), { ...OPTIONS, totp: true });

    expect(subject.button).toBeDefined();
    expect(code).not.toBeNull();
  });

  it('submits the server token through the core form', async () => {
    const { send, code, submitted, password } = await ready(async () => ({ token: 'nrpk-sudo:t' }));

    code.value = '123 456';
    send.click();

    await vi.waitFor(() => expect(submitted).toEqual(['nrpk-sudo:t']));
    expect(totpRequests()[0].body).toEqual({ claim: 'claim-1', code: '123456' });
    expect(password.value).toBe('');
  });

  it('confirms with the enter key', async () => {
    const { code, submitted } = await ready(async () => ({ token: 't' }));

    code.value = '123456';
    code.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true }));

    await vi.waitFor(() => expect(submitted).toEqual(['t']));
  });

  it('confirms with the button of the dialog when only the code is filled in', async () => {
    // The footer button submits the core form, whose required password is empty.
    const { code, password, submitted } = await ready(async () => ({ token: 't' }));

    code.value = '123456';
    expect(password.checkValidity()).toBe(false);

    await vi.waitFor(() => expect(submitted).toEqual(['t']));
  });

  it('leaves an empty password field to the browser when there is no code', async () => {
    const { password } = await ready(async () => ({ token: 't' }));
    const invalid = new Event('invalid', { cancelable: true });

    password.dispatchEvent(invalid);

    expect(invalid.defaultPrevented).toBe(false);
    expect(totpRequests()).toHaveLength(0);
  });

  it('moves the focus to the passkey button when the app is locked', async () => {
    const { subject, send, code } = await ready(
      async () => {
        throw refusal(403, { error: 'Verification failed', locked: true });
      },
      { ...OPTIONS, totp: true },
    );

    code.value = '000000';
    send.click();

    await vi.waitFor(() => expect(code.isConnected).toBe(false));
    expect(document.activeElement).toBe(subject.button);
  });

  it('does not send a hidden code in install tool password mode', async () => {
    const { element, code, password } = await ready(async () => ({ token: 't' }));
    code.value = '123456';
    element.useInstallToolPassword = true;
    const invalid = new Event('invalid', { cancelable: true });

    password.dispatchEvent(invalid);

    expect(invalid.defaultPrevented).toBe(false);
    expect(totpRequests()).toHaveLength(0);
  });

  it('leaves the field alone when the dialog changed to install tool password mode meanwhile', async () => {
    const { element, subject, code, form, password } = await ready(async () => ({ token: 't' }));
    code.value = '123456';

    const confirmation = subject.confirmTotp();
    element.useInstallToolPassword = true;
    password.value = 'typed';
    await confirmation;

    expect(totpRequests()).toHaveLength(1);
    expect(form.requestSubmit).not.toHaveBeenCalled();
    expect(password.value).toBe('typed');
  });

  it('sends nothing for an incomplete code', async () => {
    const { subject, send, code } = await ready(async () => ({ token: 't' }));

    code.value = '1234';
    send.click();

    await vi.waitFor(() => expect(subject.error.classList.contains('d-none')).toBe(false));
    expect(totpRequests()).toHaveLength(0);
  });

  it('empties the field after a wrong code and lets the user try again', async () => {
    const { subject, send, code, form } = await ready(async () => {
      throw refusal(403, { error: 'Verification failed', locked: false });
    });

    code.value = '000000';
    send.click();

    await vi.waitFor(() => expect(subject.error.textContent).toContain('wrong or has expired'));
    expect(code.value).toBe('');
    await vi.waitFor(() => expect(send.disabled).toBe(false));
    expect(code.isConnected).toBe(true);
    expect(form.requestSubmit).not.toHaveBeenCalled();
  });

  it('removes the field when the app is locked and keeps the message', async () => {
    const { subject, send, code, password } = await ready(async () => {
      throw refusal(403, { error: 'Verification failed', locked: true });
    });

    code.value = '000000';
    send.click();

    await vi.waitFor(() => expect(subject.error.textContent).toContain('can no longer confirm'));
    expect(code.isConnected).toBe(false);
    expect(subject.error.isConnected).toBe(true);
    expect(document.activeElement).toBe(password);
    // The password is the only way left; its empty field is the browser's again.
    const invalid = new Event('invalid', { cancelable: true });
    password.dispatchEvent(invalid);
    expect(invalid.defaultPrevented).toBe(false);
  });

  it('says so when there were too many attempts', async () => {
    const { subject, send, code } = await ready(async () => {
      throw refusal(429, { error: 'Too many attempts' });
    });

    code.value = '000000';
    send.click();

    await vi.waitFor(() => expect(subject.error.textContent).toContain('Too many attempts'));
  });

  it('shows a general message when the answer cannot be read', async () => {
    const { subject, send, code } = await ready(async () => {
      throw new Error('network');
    });

    code.value = '000000';
    send.click();

    await vi.waitFor(() => expect(subject.error.textContent).toContain('could not be checked'));
  });
});
