/**
 * Unit tests for the SHIPPED MfaFix.js: the bounds of the grace period apply
 * only while the level "Required" is selected.
 *
 * The module's constructor waits for DocumentService.ready(), which the stub
 * never resolves, so each test calls initialize() itself.
 *
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
import { describe, it, expect, beforeEach } from 'vitest';

const { default: mfaFix } = await import('@netresearch/nr-passkeys-be/MfaFix.js');

function renderForm(selectedLevel) {
  const form = document.createElement('form');
  const level = document.createElement('select');
  level.id = 'passkey-mfa-fix-level';
  level.name = 'level';
  for (const value of ['off', 'encourage', 'required', 'enforced']) {
    const option = document.createElement('option');
    option.value = value;
    option.textContent = value;
    level.append(option);
  }
  const graceDays = document.createElement('input');
  graceDays.type = 'number';
  graceDays.id = 'passkey-mfa-fix-grace-days';
  graceDays.name = 'graceDays';
  graceDays.step = '1';
  graceDays.value = '14';
  graceDays.dataset.graceDaysMin = '1';
  graceDays.dataset.graceDaysMax = '365';
  form.append(level, graceDays);
  document.body.append(form);
  level.value = selectedLevel;

  return { level, graceDays };
}

function choose(level, value) {
  level.value = value;
  level.dispatchEvent(new Event('change'));
}

describe('grace period bounds', () => {
  beforeEach(() => {
    document.body.replaceChildren();
  });

  it('applies the bounds when the form opens with the level "Required"', () => {
    const { graceDays } = renderForm('required');
    mfaFix.initialize();

    expect(graceDays.min).toBe('1');
    expect(graceDays.max).toBe('365');
    graceDays.value = '0';
    expect(graceDays.validity.rangeUnderflow).toBe(true);
    graceDays.value = '366';
    expect(graceDays.validity.rangeOverflow).toBe(true);
  });

  it.each(['off', 'encourage', 'enforced'])('sets no bounds for the level "%s"', (value) => {
    const { graceDays } = renderForm(value);
    mfaFix.initialize();

    expect(graceDays.hasAttribute('min')).toBe(false);
    expect(graceDays.hasAttribute('max')).toBe(false);
    graceDays.value = '0';
    expect(graceDays.checkValidity()).toBe(true);
  });

  it('follows a change of the level in both directions', () => {
    const { level, graceDays } = renderForm('enforced');
    mfaFix.initialize();
    graceDays.value = '0';
    expect(graceDays.checkValidity()).toBe(true);

    choose(level, 'required');
    expect(graceDays.validity.rangeUnderflow).toBe(true);

    choose(level, 'enforced');
    expect(graceDays.checkValidity()).toBe(true);
  });

  it('does nothing on a page without the form', () => {
    const other = document.createElement('p');
    other.textContent = 'other module';
    document.body.append(other);

    expect(() => mfaFix.initialize()).not.toThrow();
  });
});
