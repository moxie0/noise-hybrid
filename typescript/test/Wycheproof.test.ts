import { readFileSync } from 'node:fs';
import { describe, expect, test } from 'vitest';
import { DiffieHellman } from '../src/crypto/DiffieHellman.js';
import { P384DiffieHellman } from '../src/crypto/P384DiffieHellman.js';
import { P521DiffieHellman } from '../src/crypto/P521DiffieHellman.js';
import { InvalidKeyError } from '../src/errors.js';
import { bytes, hex } from './support.js';

interface Case  { tcId: number, comment: string, public: string, private: string, shared: string, result: string, flags: string[] }
interface Group { tests: Case[] }

const CURVES: [string, DiffieHellman][] = [
  ['secp384r1', new P384DiffieHellman()],
  ['secp521r1', new P521DiffieHellman()],
];

/**
 * Project Wycheproof's ECDH vectors, which are built around the edge cases
 * of curve arithmetic.
 *
 * Their public keys are SEC 1 points, and this protocol's are
 * x-coordinates, so each vector is used for the x-coordinate of its point.
 * The vectors about malformed encodings have no counterpart here.
 */
describe.each(CURVES)('Wycheproof %s', (curve, diffieHellman) => {

  const cases  = readCases(curve);
  const length = diffieHellman.getPublicKeyLength();

  test('has vectors', () => {
    expect(cases.filter(isAgreement).length).toBeGreaterThan(500);
    expect(cases.filter(isOffCurve).length).toBeGreaterThan(0);
    expect(cases.filter(each => isAgreement(each) && each.shared.startsWith('00')).length).toBeGreaterThan(20);
    expect(cases.filter(each => isAgreement(each) && xOf(each)[0] === 0x00).length).toBeGreaterThan(0);
  });

  test('agrees on the shared secret of every valid vector', () => {
    for (const each of cases.filter(isAgreement)) {
      const secret = diffieHellman.agree(scalarOf(each.private), xOf(each));

      expect(hex(secret), `tcId ${each.tcId}: ${each.comment}`).toBe(each.shared);
    }
  });

  test('rejects every x-coordinate that no point on the curve has', () => {
    for (const each of cases.filter(isOffCurve)) {
      expect(() => diffieHellman.agree(scalarOf(each.private), xOf(each)), `tcId ${each.tcId}: ${each.comment}`).toThrow(InvalidKeyError);
    }
  });

  /**
   * A valid vector with an uncompressed point.
   */
  function isAgreement(each: Case): boolean {
    return each.result === 'valid' && each.public.startsWith('04') && each.public.length === 2 * (1 + 2 * length);
  }

  /**
   * A compressed point that cannot be decompressed, for want of a point
   * on the curve with its x-coordinate.
   */
  function isOffCurve(each: Case): boolean {
    return each.flags.includes('InvalidCompressedPublic') && each.public.length === 2 * (1 + length);
  }

  /**
   * The x-coordinate follows the first byte of a point, compressed or not.
   */
  function xOf(each: Case): Uint8Array {
    return bytes(each.public).slice(1, 1 + length);
  }

  /**
   * Wycheproof writes a private key as a number, with or without leading
   * zeros.
   */
  function scalarOf(privateKey: string): Uint8Array {
    const length = 2 * diffieHellman.getPrivateKeyLength();

    return bytes(privateKey.replace(/^(00)+/, '').padStart(length, '0'));
  }
});

function readCases(curve: string): Case[] {
  const file = new URL(`../../vectors/wycheproof/ecdh_${curve}_ecpoint_test.json`, import.meta.url);

  return (JSON.parse(readFileSync(file, 'utf8')).testGroups as Group[]).flatMap(group => group.tests);
}
