/**
 * MFA fix - the form of the goal "passkey enforcement for a group".
 *
 * The grace period counts only for the level "Required". The template carries
 * its bounds as data attributes, and this module turns them into min and max
 * only while that level is selected, so that the browser does not refuse the
 * preview of another level for a grace period the preview does not use. The
 * server checks the bounds for "Required" in any case (MfaFixPlanner).
 *
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
import DocumentService from '@typo3/core/document-service.js';

const LEVEL_WITH_GRACE_PERIOD = 'required';

class MfaFix {
  constructor() {
    DocumentService.ready().then(() => this.initialize());
  }

  initialize() {
    const level = document.getElementById('passkey-mfa-fix-level');
    const graceDays = document.getElementById('passkey-mfa-fix-grace-days');

    if (!(level instanceof HTMLSelectElement) || !(graceDays instanceof HTMLInputElement)) {
      return;
    }

    // The preview renders the form again with the level of the request selected.
    this.applyBounds(level, graceDays);
    level.addEventListener('change', () => this.applyBounds(level, graceDays));
  }

  /**
   * @param {HTMLSelectElement} level
   * @param {HTMLInputElement} graceDays
   */
  applyBounds(level, graceDays) {
    if (level.value === LEVEL_WITH_GRACE_PERIOD) {
      graceDays.min = graceDays.dataset.graceDaysMin ?? '';
      graceDays.max = graceDays.dataset.graceDaysMax ?? '';
    } else {
      graceDays.removeAttribute('min');
      graceDays.removeAttribute('max');
    }
  }
}

export default new MfaFix();
