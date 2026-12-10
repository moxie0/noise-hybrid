import { InvalidKeyError } from '../errors.js';
import { DiffieHellman } from './DiffieHellman.js';
import { RandomSource } from './RandomSource.js';
import { RawKeyPair } from './RawKeyPair.js';

const EVEN_Y = 0x02;

/**
 * The parts of a NIST curve implementation that Diffie-Hellman needs.
 */
export interface NistCurve {
  getPublicKey(privateKey: Uint8Array, isCompressed: boolean): Uint8Array;
  getSharedSecret(privateKey: Uint8Array, publicKey: Uint8Array, isCompressed: boolean): Uint8Array;
  utils: { isValidSecretKey(privateKey: Uint8Array): boolean };
}

/**
 * Diffie-Hellman on a NIST curve.
 *
 * A private key is a big-endian scalar. A public key is the x-coordinate
 * of a point, big-endian and the length of a scalar: the compact
 * representation of RFC 6090. A shared secret is the x-coordinate of the
 * agreed point.
 */
export abstract class NistDiffieHellman implements DiffieHellman {

  private readonly name:         string;
  private readonly curve:        NistCurve;
  private readonly scalarLength: number;
  private readonly topByteMask:  number;
  private readonly random:       RandomSource;

  /**
   * @param topByteMask the bits of a scalar's first byte that the group
   *                    order reaches
   */
  protected constructor(name: string, curve: NistCurve, scalarLength: number, topByteMask: number, random: RandomSource) {
    this.name         = name;
    this.curve        = curve;
    this.scalarLength = scalarLength;
    this.topByteMask  = topByteMask;
    this.random       = random;
  }

  getName(): string {
    return this.name;
  }

  getPublicKeyLength(): number {
    return this.scalarLength;
  }

  getPrivateKeyLength(): number {
    return this.scalarLength;
  }

  generateKeyPair(): RawKeyPair {
    const privateKey = this.generatePrivateKey();

    return { privateKey, publicKey: this.curve.getPublicKey(privateKey, true).slice(1) };
  }

  /**
   * Two points share an x-coordinate, one the negation of the other, and
   * both lead to the same shared secret. The one with an even y stands
   * for either.
   *
   * An x-coordinate that no point on the curve has is rejected, as is one
   * not below the field prime. The curve has prime order, so there are no
   * points of small order to rule out.
   */
  agree(privateKey: Uint8Array, publicKey: Uint8Array): Uint8Array {
    if (publicKey.length !== this.getPublicKeyLength()) {
      throw new InvalidKeyError(`Expected a ${this.getPublicKeyLength()} byte x-coordinate for ${this.name} public key, got ${publicKey.length}`);
    }

    try {
      return this.curve.getSharedSecret(privateKey, this.withEvenY(publicKey), true).slice(1);
    } catch (error) {
      throw new InvalidKeyError(`Invalid ${this.name} public key`, { cause: error });
    }
  }

  private withEvenY(x: Uint8Array): Uint8Array {
    const point = new Uint8Array(1 + x.length);
    point[0] = EVEN_Y;
    point.set(x, 1);

    return point;
  }

  /**
   * Draws a scalar's worth of bytes and clears any bits above the group
   * order's length, then draws again in the unlikely case that the result
   * is zero or not below the order.
   */
  private generatePrivateKey(): Uint8Array {
    for (;;) {
      const candidate = Uint8Array.from(this.random(this.scalarLength));
      candidate[0]! &= this.topByteMask;

      if (this.curve.utils.isValidSecretKey(candidate)) {
        return candidate;
      }
    }
  }
}
