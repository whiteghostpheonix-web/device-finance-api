import test from 'node:test';
import assert from 'node:assert/strict';
import { isValidDeviceIdentifier, isValidImei } from '../src/device-identifier.js';

test('accepts a valid 15-digit IMEI', () => {
  assert.equal(isValidImei('490154203237518'), true);
  assert.equal(isValidDeviceIdentifier('490154203237518'), true);
});

test('rejects an IMEI with an incorrect check digit', () => {
  assert.equal(isValidImei('490154203237519'), false);
  assert.equal(isValidDeviceIdentifier('490154203237519'), false);
});

test('rejects numeric identifiers that are neither 15-digit IMEIs nor 16-character Android IDs', () => {
  assert.equal(isValidDeviceIdentifier('12345678901234'), false);
  assert.equal(isValidDeviceIdentifier('12345678901234567'), false);
});

test('preserves 16-character Android IDs, including numeric-only IDs', () => {
  assert.equal(isValidDeviceIdentifier('841bd7e1c2e5e1c0'), true);
  assert.equal(isValidDeviceIdentifier('1234567890123456'), true);
});

test('preserves supported legacy alphanumeric device identifiers', () => {
  assert.equal(isValidDeviceIdentifier('device-android-01'), true);
});

test('rejects empty, too-short, too-long, and unsupported identifiers', () => {
  assert.equal(isValidDeviceIdentifier(''), false);
  assert.equal(isValidDeviceIdentifier('12345'), false);
  assert.equal(isValidDeviceIdentifier('device-id-that-is-far-too-long-for-the-field'), false);
  assert.equal(isValidDeviceIdentifier('device id'), false);
});
