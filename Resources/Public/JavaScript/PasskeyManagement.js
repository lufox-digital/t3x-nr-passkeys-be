/**
 * Passkey management panel of the User Settings and of the edit page of the
 * MFA provider "Passkey".
 *
 * Both pages put the panel inside a core form. No control here may submit that
 * form: buttons are type="button", Enter in a text field is handled here, and
 * no control has a name.
 *
 * Uses TYPO3 native APIs:
 * - AjaxRequest with sudoModeInterceptor for write operations
 * - Notification for user feedback; its element is no live region, so the
 *   message also goes into the status element of the panel
 * - Modal for confirmation dialogs
 *
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
import AjaxRequest from '@typo3/core/ajax/ajax-request.js';
import DocumentService from '@typo3/core/document-service.js';
import Notification from '@typo3/backend/notification.js';
import Modal from '@typo3/backend/modal.js';
import { SeverityEnum } from '@typo3/backend/enum/severity.js';
import { sudoModeInterceptor } from '@typo3/backend/security/sudo-mode-interceptor.js';
import { confirmEmailAddress, isEmailConfirmationRequired } from '@netresearch/nr-passkeys-be/Util/EmailConfirmation.js';
import { base64urlToBuffer, bufferToBase64url, bufferToBase64 } from '@netresearch/nr-passkeys-be/Util/Base64.js';

class PasskeyManagement {
  constructor() {
    DocumentService.ready().then(() => this.initialize());
  }

  initialize() {
    this.container = document.getElementById('passkey-management-container');
    if (!this.container) {
      return;
    }

    this.listUrl = this.container.dataset.listUrl;
    this.registerOptionsUrl = this.container.dataset.registerOptionsUrl;
    this.registerVerifyUrl = this.container.dataset.registerVerifyUrl;
    this.renameUrl = this.container.dataset.renameUrl;
    this.removeUrl = this.container.dataset.removeUrl;
    this.emailCodeUrl = this.container.dataset.emailCodeUrl;
    // An administrator who switched to the user sees the list without controls.
    this.readOnly = this.container.dataset.readOnly === 'true';

    this.listBody = document.getElementById('passkey-list-body');
    this.addBtn = document.getElementById('passkey-add-btn');
    this.warningEl = document.getElementById('passkey-single-warning');
    this.emptyEl = document.getElementById('passkey-empty');
    this.countEl = document.getElementById('passkey-count');
    this.statusEl = document.getElementById('passkey-status');
    this.nameInput = document.getElementById('passkey-name-input');

    // Listing, renaming and removing need no WebAuthn.
    void this.loadPasskeys();
    if (this.readOnly) {
      return;
    }

    // Use top-level window for WebAuthn API calls.
    // TYPO3 renders the Setup module inside an iframe (typo3-iframe-module).
    // Browser extensions like Bitwarden intercept navigator.credentials and fail
    // inside iframes with "Invalid sameOriginWithAncestors" because they cannot
    // determine the frame hierarchy. Using window.top avoids this entirely.
    this.credentialsAPI = navigator.credentials;
    try {
      if (window.top && window.top !== window && window.top.navigator && window.top.navigator.credentials) {
        this.credentialsAPI = window.top.navigator.credentials;
      }
    } catch (e) {
      // Cross-origin iframe - fall back to current window
    }

    this.bindNameInput();

    // Check WebAuthn support
    if (!window.PublicKeyCredential) {
      Notification.warning(
        this.translate('js.manage.unsupported.title', 'WebAuthn not supported'),
        this.translate('js.manage.unsupported.body', 'Your browser does not support Passkeys (WebAuthn).'),
        0,
      );
      if (this.addBtn) {
        this.addBtn.disabled = true;
      }
      return;
    }

    // Check secure context (HTTPS required for WebAuthn)
    if (window.isSecureContext === false) {
      Notification.warning(
        this.translate('js.manage.https.title', 'HTTPS required'),
        this.translate('js.manage.https.body', 'Passkeys require a secure connection (HTTPS).'),
        0,
      );
      if (this.addBtn) {
        this.addBtn.disabled = true;
      }
      return;
    }

    if (this.addBtn) {
      this.addBtn.addEventListener('click', () => this.handleAddPasskey());
    }
  }

  /**
   * Keeps Enter in the name field from submitting the core form around the
   * panel and adds the passkey instead. Enter that ends an IME composition
   * belongs to the input method.
   */
  bindNameInput() {
    if (!this.nameInput) {
      return;
    }
    this.nameInput.addEventListener('keydown', (event) => {
      if (event.key !== 'Enter' || event.isComposing) {
        return;
      }
      event.preventDefault();
      if (this.addBtn && !this.addBtn.disabled) {
        void this.handleAddPasskey();
      }
    });
  }

  /**
   * Shows a notification and puts its message into the status element, which
   * screen readers announce. An empty status in between makes the same message
   * count as a change the next time.
   *
   * @param {'success'|'info'|'warning'|'error'} severity
   * @param {string} title
   * @param {string} message
   */
  notify(severity, title, message) {
    Notification[severity](title, message);
    if (this.statusEl) {
      this.statusEl.textContent = '';
      setTimeout(() => {
        this.statusEl.textContent = message;
      }, 100);
    }
  }

  /**
   * Reload the passkey list. A failure is shown as a notification, so the
   * returned promise never rejects and callers discard it with `void`.
   */
  async loadPasskeys() {
    const failure = await this.drawList();
    if (failure) {
      this.notify('error', this.translate('js.manage.load.failed', 'Load failed'), failure);
    }
  }

  /**
   * @returns {Promise<string>} why the list could not be loaded, or an empty string
   */
  async drawList() {
    try {
      const response = await new AjaxRequest(this.listUrl).get();
      const data = await response.resolve();
      this.renderList(data.credentials, data.enforcementEnabled);
      return '';
    } catch (error) {
      return this.resolveErrorMessage(error, this.translate('js.manage.load.failedBody', 'Failed to load passkeys.'));
    }
  }

  renderList(credentials, enforcementEnabled) {
    if (!this.listBody) {
      return;
    }

    while (this.listBody.firstChild) {
      this.listBody.removeChild(this.listBody.firstChild);
    }

    if (credentials.length === 0) {
      if (this.emptyEl) {
        this.emptyEl.classList.remove('d-none');
      }
      if (this.warningEl) {
        this.warningEl.classList.add('d-none');
      }
      this.showCount(0);
      return;
    }

    if (this.emptyEl) {
      this.emptyEl.classList.add('d-none');
    }
    this.showCount(credentials.length);
    if (this.warningEl) {
      this.warningEl.classList.toggle('d-none', credentials.length > 1);
    }

    credentials.forEach((cred) => {
      const row = document.createElement('tr');

      // Label cell
      const labelCell = document.createElement('td');
      const labelSpan = document.createElement('span');
      labelSpan.className = 'passkey-label';
      labelSpan.textContent = cred.label || this.translate('js.manage.unnamed', 'Unnamed');
      labelSpan.dataset.uid = cred.uid;
      labelCell.appendChild(labelSpan);

      // A non-discoverable passkey works on the button, but the browser can
      // never offer it in the username field's autofill menu — say so here
      // rather than leaving the user to wonder why one passkey appears there
      // and another does not. `null` means the authenticator never reported,
      // which is not the same as "not discoverable" and stays unmarked.
      if (cred.discoverable === false) {
        const hint = document.createElement('span');
        hint.className = 'badge badge-default ms-2';
        hint.textContent = this.translate('js.manage.notDiscoverable', 'No autofill');
        hint.title = this.translate(
          'js.manage.notDiscoverable.title',
          'This passkey is not stored as a discoverable credential, so it cannot be offered in the username field. Use the passkey button, or register it again to get autofill.',
        );
        labelCell.appendChild(hint);
      }

      row.appendChild(labelCell);

      // Created date cell
      const createdCell = document.createElement('td');
      createdCell.textContent = cred.createdAt ? this.formatTimestamp(cred.createdAt) : '-';
      row.appendChild(createdCell);

      // Last used cell
      const lastUsedCell = document.createElement('td');
      lastUsedCell.textContent = cred.lastUsedAt ? this.formatTimestamp(cred.lastUsedAt) : this.translate('js.manage.never', 'Never');
      row.appendChild(lastUsedCell);

      if (this.readOnly) {
        this.listBody.appendChild(row);
        return;
      }

      // Actions cell
      const actionsCell = document.createElement('td');
      const actions = document.createElement('div');
      actions.className = 'd-flex flex-wrap gap-1';
      actionsCell.appendChild(actions);

      const renameBtn = document.createElement('button');
      renameBtn.type = 'button';
      renameBtn.className = 'btn btn-sm btn-default';
      renameBtn.textContent = this.translate('js.manage.rename', 'Rename');
      renameBtn.addEventListener('click', () => rename());
      actions.appendChild(renameBtn);

      const removeBtn = document.createElement('button');
      removeBtn.type = 'button';
      removeBtn.className = 'btn btn-sm btn-danger';
      removeBtn.textContent = this.translate('js.manage.remove', 'Remove');
      removeBtn.addEventListener('click', () => this.handleRemove(cred.uid, cred.label, removeBtn));
      actions.appendChild(removeBtn);

      // Out of the row's context, "Rename" and "Remove" do not say which passkey.
      const nameButtons = () => {
        const name = cred.label || this.translate('js.manage.unnamed', 'Unnamed');
        renameBtn.setAttribute('aria-label', this.translate('js.manage.rename.named', 'Rename passkey "%s"').replace('%s', () => name));
        removeBtn.setAttribute('aria-label', this.translate('js.manage.remove.named', 'Remove passkey "%s"').replace('%s', () => name));
      };
      nameButtons();
      labelSpan.addEventListener('dblclick', () => rename());
      const rename = () => this.startRename(labelSpan, cred.uid, renameBtn, (label) => {
        cred.label = label;
        nameButtons();
      });

      row.appendChild(actionsCell);
      this.listBody.appendChild(row);
    });
  }

  /** The badge colours are those of PasskeySettingsPanel::buildHtml(). */
  showCount(count) {
    if (!this.countEl) {
      return;
    }
    const state = ['warning', 'info'][count] || 'success';
    this.countEl.className = 'badge badge-' + state;
    this.countEl.textContent = String(count);
  }

  async handleAddPasskey() {
    const nameInput = this.nameInput;
    const label = nameInput ? nameInput.value.trim() : '';
    const focusAfter = document.activeElement === nameInput ? nameInput : this.addBtn;
    this.setAddLoading(true);

    try {
      // Step 1: Get registration options (sudo mode protected)
      const optionsResponse = await this.postRegistration(this.registerOptionsUrl, {});
      const optionsData = await optionsResponse.resolve();
      const options = optionsData.options;
      const challengeToken = optionsData.challengeToken;

      // Step 2: Create credential with browser
      const publicKeyOptions = {
        challenge: base64urlToBuffer(options.challenge),
        rp: {
          name: options.rp.name,
          id: options.rp.id,
        },
        user: {
          id: base64urlToBuffer(options.user.id),
          name: options.user.name,
          displayName: options.user.displayName,
        },
        pubKeyCredParams: options.pubKeyCredParams.map((p) => ({ type: p.type, alg: p.alg })),
        timeout: options.timeout || 60000,
        attestation: options.attestation || 'none',
        authenticatorSelection: options.authenticatorSelection || {},
      };

      if (options.excludeCredentials) {
        publicKeyOptions.excludeCredentials = options.excludeCredentials.map((cred) => ({
          type: cred.type,
          id: base64urlToBuffer(cred.id),
          transports: cred.transports || [],
        }));
      }

      const credential = await this.credentialsAPI.create({ publicKey: publicKeyOptions });

      // Step 3: Encode and send to server (sudo mode protected)
      const credentialResponse = {
        id: bufferToBase64url(credential.rawId),
        rawId: bufferToBase64(credential.rawId),
        type: credential.type,
        response: {
          clientDataJSON: bufferToBase64url(credential.response.clientDataJSON),
          attestationObject: bufferToBase64url(credential.response.attestationObject),
        },
      };

      if (credential.response.getTransports) {
        credentialResponse.response.transports = credential.response.getTransports();
      }

      // credProps.rk says whether the authenticator stored a discoverable
      // credential. It travels outside the attestation object, so the server
      // cannot read it from the response — it has to be forwarded. Undefined
      // when the authenticator stayed silent; that stays undefined rather than
      // being turned into false, because "did not say" is not "did not".
      let discoverable;
      if (typeof credential.getClientExtensionResults === 'function') {
        const extensionResults = credential.getClientExtensionResults() || {};
        if (extensionResults.credProps && typeof extensionResults.credProps.rk === 'boolean') {
          discoverable = extensionResults.credProps.rk;
        }
      }

      const verifyPayload = {
        credential: credentialResponse,
        challengeToken: challengeToken,
        label: label || 'Passkey',
      };
      if (typeof discoverable === 'boolean') {
        verifyPayload.discoverable = discoverable;
      }

      const verifyResponse = await this.postRegistration(this.registerVerifyUrl, verifyPayload);
      const verifyData = await verifyResponse.resolve();
      if (verifyData.status === 'ok') {
        this.notify(
          'success',
          this.translate('js.manage.register.success.title', 'Passkey registered'),
          this.translate('js.manage.register.success.body', 'Passkey registered successfully.'),
        );
        if (nameInput) {
          nameInput.value = 'Passkey';
        }
        void this.loadPasskeys();
      } else {
        this.notify(
          'error',
          this.translate('js.manage.register.failed.title', 'Registration failed'),
          verifyData.error || this.translate('js.manage.register.failed.body', 'Registration failed.'),
        );
      }
    } catch (error) {
      if (error.name === 'NotAllowedError' || error.name === 'AbortError') {
        this.notify(
          'info',
          this.translate('js.manage.register.cancelled.title', 'Cancelled'),
          this.translate('js.manage.register.cancelled.body', 'Registration was cancelled.'),
        );
      } else {
        this.notify(
          'error',
          this.translate('js.manage.register.failed.title', 'Registration failed'),
          await this.resolveErrorMessage(error, this.translate('js.manage.register.failed.body2', 'Failed to register passkey.')),
        );
      }
    }

    this.setAddLoading(false);
    // Disabling the controls dropped the focus.
    this.restoreFocus(focusAfter);
  }

  /** Whether nothing on the page has the focus, as after the focused element was removed. */
  hasNoFocus() {
    return !document.activeElement || document.activeElement === document.body;
  }

  /**
   * Focuses the element unless the user has moved the focus elsewhere on the
   * page. The second attempt is for the sudo mode dialog of TYPO3 14: it closes
   * shortly after the request it let through has ended and takes the focus out
   * of this document.
   */
  restoreFocus(element) {
    const focus = () => {
      if (element && this.hasNoFocus()) {
        element.focus();
      }
    };
    focus();
    setTimeout(focus, 500);
  }

  /**
   * Posts a registration step. While the option "Confirm MFA setup by email" is
   * on and the session has not entered the emailed code, the server answers 403
   * with emailConfirmationRequired; the code is asked for in a dialog and the
   * step is sent again. A dialog closed without the code ends the registration
   * like a cancelled browser prompt.
   */
  async postRegistration(url, payload) {
    try {
      return await new AjaxRequest(url).addMiddleware(sudoModeInterceptor).post(payload);
    } catch (error) {
      if (!this.emailCodeUrl || !(await isEmailConfirmationRequired(error))) {
        throw error;
      }
      const confirmed = await confirmEmailAddress(this.emailCodeUrl, (key, fallback) => this.translate(key, fallback));
      if (!confirmed) {
        const cancelled = new Error('Email confirmation cancelled');
        cancelled.name = 'AbortError';
        throw cancelled;
      }
      return new AjaxRequest(url).addMiddleware(sudoModeInterceptor).post(payload);
    }
  }

  /**
   * Replaces the label with a text field. Enter or leaving the field saves,
   * Escape discards. After a key press the focus goes to focusAfter, because
   * the field it was in is gone.
   */
  startRename(labelSpan, uid, focusAfter = null, onRenamed = () => {}) {
    if (labelSpan.querySelector('input')) {
      return;
    }
    const currentLabel = labelSpan.textContent;
    const input = document.createElement('input');
    input.type = 'text';
    input.className = 'form-control form-control-sm';
    input.setAttribute('aria-label', this.translate('js.manage.rename.input', 'New name for this passkey'));
    input.value = currentLabel;
    input.maxLength = 128;

    labelSpan.textContent = '';
    labelSpan.appendChild(input);
    input.focus();
    input.select();

    // Removing the focused field fires blur, and so does the sudo mode dialog.
    let finished = false;
    const commitRename = async () => {
      if (finished) {
        return;
      }
      finished = true;
      const newLabel = input.value.trim();
      if (newLabel === '' || newLabel === currentLabel) {
        labelSpan.textContent = currentLabel;
        return;
      }

      try {
        const response = await new AjaxRequest(this.renameUrl)
          .addMiddleware(sudoModeInterceptor)
          .post({ uid: uid, label: newLabel });
        const data = await response.resolve();
        if (data.status === 'ok') {
          labelSpan.textContent = newLabel;
          onRenamed(newLabel);
          this.notify(
            'success',
            this.translate('js.manage.rename.success.title', 'Passkey renamed'),
            this.translate('js.manage.rename.success.body', 'Passkey renamed successfully.'),
          );
        } else {
          labelSpan.textContent = currentLabel;
          this.notify(
            'error',
            this.translate('js.manage.rename.failed.title', 'Rename failed'),
            data.error || this.translate('js.manage.rename.failed.body', 'Failed to rename passkey.'),
          );
        }
      } catch (error) {
        labelSpan.textContent = currentLabel;
        this.notify(
          'error',
          this.translate('js.manage.rename.failed.title', 'Rename failed'),
          await this.resolveErrorMessage(error, this.translate('js.manage.rename.failed.body', 'Failed to rename passkey.')),
        );
      }
    };

    input.addEventListener('blur', commitRename);
    input.addEventListener('keydown', async (e) => {
      if (e.isComposing) {
        return;
      }
      if (e.key === 'Enter') {
        e.preventDefault();
        input.readOnly = true;
        await commitRename();
        this.restoreFocus(focusAfter);
      }
      if (e.key === 'Escape') {
        finished = true;
        labelSpan.textContent = currentLabel;
        this.restoreFocus(focusAfter);
      }
    });
  }

  handleRemove(uid, label, removeBtn = null) {
    const name = label || this.translate('js.manage.unnamed', 'Unnamed');
    let removal = null;
    let index = -1;
    // Modal renders a string as text, so the label needs no escaping here.
    const modal = Modal.show(
      this.translate('js.manage.remove.confirm.title', 'Remove passkey'),
      this.translate('js.manage.remove.confirm.body', 'Are you sure you want to remove the passkey "%s"?').replace('%s', () => name),
      SeverityEnum.warning,
      [
        {
          text: this.translate('js.button.cancel', 'Cancel'),
          active: true,
          btnClass: 'btn-default',
          name: 'cancel',
          trigger: (event, modal) => {
            modal.hideModal();
          },
        },
        {
          text: this.translate('js.manage.remove', 'Remove'),
          btnClass: 'btn-danger',
          name: 'remove',
          trigger: async (event, modal) => {
            // The core runs the trigger for every click until the dialog is gone.
            if (removal) {
              return;
            }
            // The list is drawn again while the dialog still covers it. Later, a
            // button could be replaced between the press and the release of the
            // mouse, and the browser would report no click.
            index = this.rowIndexOf(removeBtn);
            removal = this.removePasskey(uid).then(async (result) => {
              const failure = result.severity === 'error' ? '' : await this.drawList();
              if (!failure) {
                return result;
              }
              removeBtn?.closest('tr')?.remove();
              this.showCount(this.listBody.rows.length);
              return { ...result, severity: 'warning', message: result.message + ' ' + failure };
            });
            await removal;
            modal.hideModal();
          },
        },
      ],
    );

    // Focus and messages wait for the dialog to close: the page behind an open
    // dialog takes no focus, and screen readers announce none of its changes.
    modal.addEventListener('typo3-modal-hidden', async () => {
      const result = await removal;
      if (result) {
        this.notify(result.severity, result.title, result.message);
      }
      if (!result || result.severity === 'error') {
        removeBtn?.focus();
        return;
      }
      // Putting the text in again makes screen readers announce a hint that
      // appeared behind the dialog.
      this.warningEl?.replaceChildren(...this.warningEl.childNodes);
      if (this.hasNoFocus()) {
        this.focusRow(index);
      }
    }, { once: true });
  }

  /**
   * @returns {Promise<{severity: 'success'|'warning'|'error', title: string, message: string}>}
   */
  async removePasskey(uid) {
    const failure = (message) => ({
      severity: 'error',
      title: this.translate('js.manage.remove.failed.title', 'Remove failed'),
      message,
    });
    const fallback = this.translate('js.manage.remove.failed.body', 'Failed to remove passkey.');
    try {
      const response = await new AjaxRequest(this.removeUrl)
        .addMiddleware(sudoModeInterceptor)
        .post({ uid: uid });
      const data = await response.resolve();
      if (data.status !== 'ok') {
        return failure(data.error || fallback);
      }
      if (data.sessionsEnded === false) {
        return {
          severity: 'warning',
          title: this.translate('js.manage.remove.success.title', 'Passkey removed'),
          message: this.translate(
            'js.manage.remove.sessionsNotEnded',
            'The passkey is removed, but other sessions of your account are still open. Ask an administrator.',
          ),
        };
      }
      return {
        severity: 'success',
        title: this.translate('js.manage.remove.success.title', 'Passkey removed'),
        message: this.translate('js.manage.remove.success.body', 'Passkey removed successfully.'),
      };
    } catch (error) {
      return failure(await this.resolveErrorMessage(error, fallback));
    }
  }

  rowIndexOf(button) {
    return button ? Array.from(this.listBody.rows).indexOf(button.closest('tr')) : -1;
  }

  /**
   * After a removal the focus goes to the passkey that took the place of the
   * removed one, or to the last one, or to the add button of an empty list.
   */
  focusRow(index) {
    const rows = this.listBody.rows;
    const row = rows[Math.min(Math.max(index, 0), rows.length - 1)];
    (row?.querySelector('button') ?? this.addBtn)?.focus();
  }

  setAddLoading(loading) {
    if (this.addBtn) {
      this.addBtn.disabled = loading;
      this.addBtn.textContent = loading
        ? this.translate('js.manage.adding', 'Registering...')
        : this.translate('js.manage.add', 'Add Passkey');
    }
    if (this.nameInput) {
      this.nameInput.disabled = loading;
    }
  }

  formatTimestamp(ts) {
    if (!ts) {
      return '-';
    }
    const d = new Date(ts * 1000);
    return d.toLocaleDateString() + ' ' + d.toLocaleTimeString();
  }

  /**
   * Translate a key from the TYPO3 inline language labels with an English fallback.
   *
   * @param {string} key
   * @param {string} fallback
   * @returns {string}
   */
  translate(key, fallback) {
    return (typeof TYPO3 !== 'undefined' && TYPO3.lang && TYPO3.lang[key]) || fallback;
  }

  /**
   * Extract a human-readable error message from a caught error.
   *
   * TYPO3's AjaxRequest throws an AjaxResponse (which has no `.message`) on any
   * non-2xx response, so `error.message` was always undefined and every failure
   * showed the generic fallback — including the important last-passkey 409. The
   * server's `{ "error": "..." }` body lives on the wrapped fetch Response, so we
   * read it from there first, then fall back to a DOMException/Error message, then
   * the provided default.
   */
  async resolveErrorMessage(error, fallback) {
    // The core answers 422 to a sudo mode route; the interceptor passes it on
    // when the user closes the dialog.
    if (error?.response?.status === 422) {
      return this.translate('js.manage.notConfirmed', 'The change was not saved, because you did not confirm your identity.');
    }
    if (error && error.response && typeof error.response.json === 'function') {
      try {
        const body = await error.response.json();
        if (body && body.error) {
          return body.error;
        }
      } catch (e) {
        // Response body was not JSON — fall through to the generic handling.
      }
    }
    if (error && typeof error.message === 'string' && error.message !== '') {
      return error.message;
    }
    return fallback;
  }
}

export default new PasskeyManagement();
