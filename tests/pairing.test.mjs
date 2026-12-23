import test from 'node:test';
import assert from 'node:assert/strict';
import {
  normalizePairingCode, formatPairingCode, validDeviceLabel, suggestDeviceLabel,
  buildPairRequest, parseCapabilities, PAIRING_CODE_LENGTH,
} from '../web/pairing.js';

// Produced by encodePairingCode() in windows/host/DeviceGrants.h for bytes i*37+5.
const HOST_VECTOR = '0MN4YX4SQVHGGBAJEYEC3SGB';

test('pairing codes normalize exactly like the host', () => {
  assert.equal(normalizePairingCode(HOST_VECTOR), HOST_VECTOR);
  assert.equal(normalizePairingCode(HOST_VECTOR.toLowerCase()), HOST_VECTOR);
  assert.equal(normalizePairingCode(formatPairingCode(HOST_VECTOR)), HOST_VECTOR);
  assert.equal(normalizePairingCode(' 0mn4 yx4s-qvhg gbaj eyec-3sgb '), HOST_VECTOR);
  assert.equal(normalizePairingCode('OMN4YX4SQVHGGBAJEYEC3SGB'), HOST_VECTOR, 'O reads as 0');
  assert.equal(normalizePairingCode('1'.repeat(23) + 'L'), '1'.repeat(24));
  assert.equal(normalizePairingCode('I'.repeat(24)), '1'.repeat(24));
  for (const bad of ['', HOST_VECTOR.slice(1), HOST_VECTOR + '0', HOST_VECTOR.slice(1) + 'U',
    HOST_VECTOR.slice(1) + '_', HOST_VECTOR.slice(1) + '\u0660', 'x'.repeat(65), null, 42,
    `${HOST_VECTOR.slice(0, 12)}\n${HOST_VECTOR.slice(12)}`]) {
    assert.equal(normalizePairingCode(bad), null, String(bad));
  }
  assert.equal(PAIRING_CODE_LENGTH, 24);
});

test('formatted codes are six groups of four', () => {
  assert.equal(formatPairingCode(HOST_VECTOR), '0MN4-YX4S-QVHG-GBAJ-EYEC-3SGB');
  assert.equal(formatPairingCode('nope'), '');
});

test('device labels follow the host limits', () => {
  assert.ok(validDeviceLabel('Điện thoại An'));
  assert.ok(validDeviceLabel('a'.repeat(64)));
  assert.ok(!validDeviceLabel('a'.repeat(65)));
  assert.ok(validDeviceLabel('đ'.repeat(32)), '64 bytes of two-byte characters');
  assert.ok(!validDeviceLabel('đ'.repeat(33)));
  for (const bad of ['', 'a\nb', 'tab\t', 'del\u007f', 'c1\u0085', 'rtl\u202eoverride', 'zero\u200bwidth',
    'bom\ufeff', 'line\u2028sep', 'iso\u2066late', 'lone\ud800', null]) {
    assert.ok(!validDeviceLabel(bad), JSON.stringify(bad));
  }
});

test('suggested labels stay generic', () => {
  assert.equal(suggestDeviceLabel('Mozilla/5.0 (Linux; Android 15; Pixel 9 Pro) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Mobile Safari/537.36'), 'Chrome Android');
  assert.equal(suggestDeviceLabel('Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Mobile/15E148 Safari/604.1'), 'Safari iPhone');
  assert.equal(suggestDeviceLabel('Mozilla/5.0 (iPad; CPU OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/131.0 Mobile/15E148 Safari/604.1'), 'Chrome iPad');
  assert.equal(suggestDeviceLabel(''), 'Browser');
  assert.ok(!suggestDeviceLabel('Pixel 9 Pro Android Chrome/1').includes('Pixel'));
});

test('pair requests carry the code only in a JSON body', () => {
  const body = JSON.parse(buildPairRequest(formatPairingCode(HOST_VECTOR).toLowerCase(), 'Safari iPhone'));
  assert.deepEqual(body, { code: HOST_VECTOR, label: 'Safari iPhone' });
  assert.throws(() => buildPairRequest('short', 'x'), /invalid-code/);
  assert.throws(() => buildPairRequest(HOST_VECTOR, ''), /invalid-label/);
});

test('capability lists are strict and ordered', () => {
  assert.deepEqual(parseCapabilities(['clipboard', 'view']), ['view', 'clipboard']);
  assert.deepEqual(parseCapabilities(['view', 'control', 'files', 'clipboard']), ['view', 'control', 'files', 'clipboard']);
  for (const bad of [[], ['control'], ['view', 'view'], ['view', 'admin'], 'view', null, ['view', 'control', 'files', 'clipboard', 'x']]) {
    assert.equal(parseCapabilities(bad), null, JSON.stringify(bad));
  }
});
