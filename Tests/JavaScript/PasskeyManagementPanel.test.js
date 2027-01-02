/**
 * The passkey management panel inside a core form, as on the edit page of the
 * MFA provider "Passkey" and in the user settings: no control may submit that
 * form, and focus and announcements follow each change.
 *
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { requests, resetRequests, respondWith } from '@typo3/core/ajax/ajax-request.js';
import { modals, press } from '@typo3/backend/modal.js';
import { notifications } from '@typo3/backend/notification.js';

const { default: management } = await import('@netresearch/nr-passkeys-be/PasskeyManagement.js');

const LAST_PASSKEY = 'Cannot remove your last passkey';

// The elements of PasskeySettingsPanel::buildHtml() that the module reads.
const PANEL = `
  <form id="core-form">
    <div id="passkey-management-container" data-list-url="/list" data-register-options-url="/options"
         data-register-verify-url="/verify" data-rename-url="/rename" data-remove-url="/remove" data-read-only="false">
      <span class="badge badge-warning" id="passkey-count">0</span>
      <div id="passkey-single-warning" class="d-none"></div>
      <input type="text" id="passkey-name-input" value="Passkey">
      <button type="button" id="passkey-add-btn">Add Passkey</button>
      <div id="passkey-status" role="status"></div>
      <div id="passkey-empty" class="d-none"></div>
      <table><tbody id="passkey-list-body"></tbody></table>
    </div>
    <button type="submit">Save</button>
  </form>`;

let credentials;
let submits;

const byId = (id) => document.getElementById(id);
const button = (name) => [...document.querySelectorAll('#passkey-list-body button')]
  .find((candidate) => candidate.getAttribute('aria-label') === name) ?? null;
const status = () => vi.waitFor(() => {
  expect(byId('passkey-status').textContent).not.toBe('');
  return byId('passkey-status').textContent;
});

/** Dispatches Enter and, as a browser does, submits the form unless it was prevented. */
function pressKey(element, key, init = {}) {
  const event = new KeyboardEvent('keydown', { key, bubbles: true, cancelable: true, ...init });
  if (element.dispatchEvent(event) && key === 'Enter' && element.form) {
    element.form.requestSubmit();
  }
}

async function render(attributes = {}) {
  document.body.replaceChildren(...new DOMParser().parseFromString(PANEL, 'text/html').body.childNodes);
  Object.assign(byId('passkey-management-container').dataset, attributes);
  byId('core-form').addEventListener('submit', (event) => {
    event.preventDefault();
    submits += 1;
  });
  management.initialize();
  await vi.waitFor(() => expect(document.querySelectorAll('#passkey-list-body tr')).toHaveLength(credentials.length));
}

beforeEach(() => {
  submits = 0;
  credentials = [
    { uid: 1, label: 'Laptop', createdAt: 1700000000, lastUsedAt: 0 },
    { uid: 2, label: 'Phone & <b>tablet</b>', createdAt: 1700000000, lastUsedAt: 0 },
  ];
  resetRequests();
  modals.length = 0;
  notifications.length = 0;
  vi.stubGlobal('PublicKeyCredential', class {});
  respondWith(({ url, body }) => {
    if (url === '/list') {
      return { credentials: credentials.map((credential) => ({ ...credential })) };
    }
    if (url === '/remove') {
      if (credentials.length === 1) {
        throw { response: { status: 409, json: async () => ({ error: LAST_PASSKEY }) } };
      }
      credentials = credentials.filter((credential) => credential.uid !== body.uid);
    }
    return { status: 'ok' };
  });
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('the core form around the panel', () => {
  it('is not submitted by the buttons of a passkey', async () => {
    await render();
    button('Rename passkey "Laptop"').click();
    button('Remove passkey "Laptop"').click();

    expect(submits).toBe(0);
    expect(modals).toHaveLength(1);
  });

  it('is not submitted by Enter in the name field, which adds the passkey', async () => {
    await render();
    pressKey(byId('passkey-name-input'), 'Enter');

    expect(submits).toBe(0);
    expect(requests.filter((request) => request.url === '/options')).toHaveLength(1);
    await status();
  });

  it('is not submitted by Enter while passkeys are unsupported, and nothing is added', async () => {
    vi.stubGlobal('PublicKeyCredential', undefined);
    await render();
    pressKey(byId('passkey-name-input'), 'Enter');

    expect(submits).toBe(0);
    expect(requests.filter((request) => request.url === '/options')).toHaveLength(0);
  });

  it('leaves Enter to an input method that is composing', async () => {
    await render();
    pressKey(byId('passkey-name-input'), 'Process', { isComposing: true });
    byId('passkey-name-input').dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', isComposing: true }));

    expect(requests.filter((request) => request.url === '/options')).toHaveLength(0);
  });

  it('gets no field from the panel, also not while a passkey is renamed', async () => {
    await render();
    button('Rename passkey "Laptop"').click();

    expect([...new FormData(byId('core-form')).keys()]).toEqual([]);
  });
});

describe('adding', () => {
  it('returns the focus to the name field after Enter and announces the outcome', async () => {
    await render();
    respondWith(() => { throw Object.assign(new Error('no'), { name: 'NotAllowedError' }); });
    byId('passkey-name-input').focus();
    pressKey(byId('passkey-name-input'), 'Enter');

    expect(await status()).toBe('Registration was cancelled.');
    expect(document.activeElement).toBe(byId('passkey-name-input'));
    expect(byId('passkey-name-input').disabled).toBe(false);
  });

  it('says that the identity was not confirmed when the sudo mode dialog was closed', async () => {
    await render();
    respondWith(() => { throw { response: { status: 422, json: async () => ({ sudoModeInitialization: {} }) } }; });
    byId('passkey-add-btn').click();

    expect(await status()).toBe('The change was not saved, because you did not confirm your identity.');
  });
});

describe('renaming', () => {
  async function startRename(newName) {
    await render();
    button('Rename passkey "Laptop"').click();
    const input = document.querySelector('.passkey-label input');
    input.value = newName;
    return input;
  }

  it('saves with Enter once, focuses the rename button and updates the names of the row', async () => {
    pressKey(await startRename('Office'), 'Enter');

    expect(await status()).toBe('Passkey renamed successfully.');
    expect(submits).toBe(0);
    expect(requests.filter((request) => request.url === '/rename').map((request) => request.body)).toEqual([{ uid: 1, label: 'Office' }]);
    expect(document.querySelector('.passkey-label').textContent).toBe('Office');
    expect(document.activeElement).toBe(button('Rename passkey "Office"'));

    button('Remove passkey "Office"').click();
    expect(modals[0].content).toContain('"Office"');
  });

  it('discards with Escape', async () => {
    const input = await startRename('Office');
    pressKey(input, 'Escape');
    // Browsers fire blur when the focused field is removed; jsdom does not.
    input.dispatchEvent(new FocusEvent('blur'));

    expect(requests.filter((request) => request.url === '/rename')).toHaveLength(0);
    expect(document.querySelector('.passkey-label').textContent).toBe('Laptop');
    expect(document.activeElement).toBe(button('Rename passkey "Laptop"'));
  });

  it('keeps the field when the rename starts a second time', async () => {
    const input = await startRename('Office');
    button('Rename passkey "Laptop"').click();

    expect(document.querySelectorAll('.passkey-label input')).toHaveLength(1);
    expect(input.isConnected).toBe(true);
  });
});

describe('removing', () => {
  it('names the passkey as it was typed, because the dialog renders text', async () => {
    await render();
    button('Remove passkey "Phone & <b>tablet</b>"').click();

    expect(modals[0].content).toBe('Are you sure you want to remove the passkey "Phone & <b>tablet</b>"?');
  });

  it('focuses the passkey that took the place of the removed one', async () => {
    await render();
    button('Remove passkey "Laptop"').click();
    press(modals[0], 'remove');

    expect(await status()).toBe('Passkey removed successfully.');
    await vi.waitFor(() => expect(document.activeElement).toBe(button('Rename passkey "Phone & <b>tablet</b>"')));
    expect(byId('passkey-count').textContent).toBe('1');
    expect(byId('passkey-count').className).toBe('badge badge-info');
  });

  it('leaves the focus where the user moved it while the list was loading', async () => {
    await render();
    let answerList;
    const list = new Promise((resolve) => {
      answerList = () => resolve({ credentials: [credentials[1]] });
    });
    respondWith(({ url }) => (url === '/list' ? list : { status: 'ok' }));
    button('Remove passkey "Laptop"').click();
    press(modals[0], 'remove');
    await vi.waitFor(() => expect(requests.filter((request) => request.url === '/list')).toHaveLength(2));
    // Escape closes the dialog at any time.
    modals[0].hideModal();

    byId('passkey-name-input').focus();
    answerList();

    await vi.waitFor(() => expect(document.querySelectorAll('#passkey-list-body tr')).toHaveLength(1));
    // The message is announced later and must not reach the next test.
    await status();
    expect(document.activeElement).toBe(byId('passkey-name-input'));
  });

  it('draws the list while the dialog is open, so that no button changes under a click', async () => {
    await render();
    let whenClosed;
    button('Remove passkey "Laptop"').click();
    modals[0].addEventListener('typo3-modal-hidden', () => {
      whenClosed = [...document.querySelectorAll('#passkey-list-body tr')];
    });
    press(modals[0], 'remove');
    await status();

    expect(whenClosed).toHaveLength(1);
    expect(document.querySelector('#passkey-list-body tr')).toBe(whenClosed[0]);
    expect(requests.filter((request) => request.url === '/list')).toHaveLength(2);
  });

  it('repeats the hint on the single passkey after the dialog, for screen readers', async () => {
    await render();
    const hint = byId('passkey-single-warning');
    hint.textContent = 'You only have one passkey registered.';
    const announced = [];
    button('Remove passkey "Laptop"').click();
    modals[0].addEventListener('typo3-modal-hidden', () => {
      new MutationObserver((records) => announced.push(...records)).observe(hint, { childList: true });
    });
    press(modals[0], 'remove');
    await status();

    expect(announced.length).toBeGreaterThan(0);
    expect(hint.textContent).toBe('You only have one passkey registered.');
  });

  it('says that the passkey is removed and that the list could not be loaded', async () => {
    await render();
    respondWith(({ url }) => {
      if (url === '/list') {
        throw { response: { status: 500, json: async () => ({}) } };
      }
      return { status: 'ok' };
    });
    button('Remove passkey "Laptop"').click();
    const shownWhileOpen = [];
    modals[0].addEventListener('typo3-modal-hidden', () => shownWhileOpen.push(...notifications), { capture: true });
    press(modals[0], 'remove');

    const message = 'Passkey removed successfully. Failed to load passkeys.';
    expect(await status()).toBe(message);
    expect(shownWhileOpen).toEqual([]);
    expect(notifications).toEqual([{ severity: 'warning', title: 'Passkey removed', message }]);
    expect(button('Remove passkey "Laptop"')).toBeNull();
    expect(byId('passkey-count').textContent).toBe('1');
    expect(document.activeElement).toBe(button('Rename passkey "Phone & <b>tablet</b>"'));
  });

  it('sends one request when the button of the dialog is pressed twice', async () => {
    await render();
    button('Remove passkey "Laptop"').click();
    press(modals[0], 'remove');
    press(modals[0], 'remove');

    expect(await status()).toBe('Passkey removed successfully.');
    expect(requests.filter((request) => request.url === '/remove')).toHaveLength(1);
  });

  it('warns when the other sessions go on, and still reloads the list', async () => {
    await render();
    respondWith(({ url }) => (url === '/list' ? { credentials: [credentials[1]] } : { status: 'ok', sessionsEnded: false }));
    button('Remove passkey "Laptop"').click();
    press(modals[0], 'remove');

    expect(await status()).toContain('other sessions of your account are still open');
    expect(notifications).toEqual([expect.objectContaining({ severity: 'warning', title: 'Passkey removed' })]);
    await vi.waitFor(() => expect(document.querySelectorAll('#passkey-list-body tr')).toHaveLength(1));
  });

  it('shows the refusal only after the dialog has closed and focuses the button again', async () => {
    credentials.pop();
    await render();
    button('Remove passkey "Laptop"').click();
    const shownWhileOpen = [];
    modals[0].addEventListener('typo3-modal-hidden', () => shownWhileOpen.push(...notifications), { capture: true });
    press(modals[0], 'remove');

    expect(await status()).toBe(LAST_PASSKEY);
    expect(shownWhileOpen).toEqual([]);
    expect(notifications).toEqual([{ severity: 'error', title: 'Remove failed', message: LAST_PASSKEY }]);
    expect(document.activeElement).toBe(button('Remove passkey "Laptop"'));
  });

  it('focuses the button again after Cancel', async () => {
    await render();
    button('Remove passkey "Laptop"').click();
    press(modals[0], 'cancel');

    await vi.waitFor(() => expect(document.activeElement).toBe(button('Remove passkey "Laptop"')));
    expect(requests.filter((request) => request.url === '/remove')).toHaveLength(0);
    expect(notifications).toEqual([]);
  });
});

describe('the list', () => {
  it('says why it is empty when it could not be loaded', async () => {
    credentials = [];
    respondWith(() => {
      throw { response: { status: 403, json: async () => ({ error: 'Not allowed' }) } };
    });
    await render();

    expect(await status()).toBe('Not allowed');
    expect(notifications).toEqual([{ severity: 'error', title: 'Load failed', message: 'Not allowed' }]);
  });

  it('has no controls for an administrator who switched to the user', async () => {
    await render({ readOnly: 'true' });

    expect(document.querySelectorAll('#passkey-list-body button')).toHaveLength(0);
    document.querySelector('.passkey-label').dispatchEvent(new MouseEvent('dblclick'));
    expect(document.querySelectorAll('.passkey-label input')).toHaveLength(0);
  });

  it('is loaded and can be managed in a browser without passkey support', async () => {
    vi.stubGlobal('PublicKeyCredential', undefined);
    await render();

    expect(byId('passkey-add-btn').disabled).toBe(true);
    expect(button('Remove passkey "Laptop"')).not.toBeNull();
  });
});
