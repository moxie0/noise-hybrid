import { describe, expect, test } from 'vitest';
import { KeyEncapsulation } from '../src/crypto/KeyEncapsulation.js';
import { MlKem1024KeyEncapsulation } from '../src/crypto/MlKem1024KeyEncapsulation.js';
import { MlKem768KeyEncapsulation } from '../src/crypto/MlKem768KeyEncapsulation.js';
import { InvalidKeyError } from '../src/errors.js';
import { Action, HandshakeState } from '../src/HandshakeState.js';
import { NoiseProtocol } from '../src/NoiseProtocol.js';
import { HandshakePattern } from '../src/pattern/HandshakePattern.js';
import { Role } from '../src/pattern/Role.js';
import { hex, utf8 } from './support.js';

interface ParameterSet {
  name:             string;
  publicKeyLength:  number;
  privateKeyLength: number;
  ciphertextLength: number;
  create:           () => KeyEncapsulation;
}

const PARAMETER_SETS: ParameterSet[] = [
  { name: 'MLKEM768',  publicKeyLength: 1184, privateKeyLength: 2400, ciphertextLength: 1088, create: () => new MlKem768KeyEncapsulation() },
  { name: 'MLKEM1024', publicKeyLength: 1568, privateKeyLength: 3168, ciphertextLength: 1568, create: () => new MlKem1024KeyEncapsulation() },
];

const CURVES = [['448', 56], ['P384', 48], ['P521', 66]] as const;
const SEED   = 32;

describe.each(PARAMETER_SETS.map(parameters => [parameters.name, parameters] as const))('%s', (_name, parameters) => {

  const mlKem = parameters.create();

  test('has the name and lengths of its parameter set', () => {
    const keyPair = mlKem.generateKeyPair();

    expect(mlKem.getName()).toBe(parameters.name);
    expect(mlKem.getPublicKeyLength()).toBe(parameters.publicKeyLength);
    expect(mlKem.getPrivateKeyLength()).toBe(parameters.privateKeyLength);
    expect(mlKem.getCiphertextLength()).toBe(parameters.ciphertextLength);
    expect(keyPair.publicKey.length).toBe(parameters.publicKeyLength);
    expect(keyPair.privateKey.length).toBe(parameters.privateKeyLength);
  });

  test('agrees on a shared secret', () => {
    const keyPair       = mlKem.generateKeyPair();
    const encapsulation = mlKem.encapsulate(keyPair.publicKey);

    expect(encapsulation.getCiphertext().length).toBe(parameters.ciphertextLength);
    expect(encapsulation.getSharedSecret().length).toBe(32);
    expect(hex(mlKem.decapsulate(keyPair.privateKey, encapsulation.getCiphertext()))).toBe(hex(encapsulation.getSharedSecret()));
  });

  test('rejects a public key of the wrong length', () => {
    const publicKey = mlKem.generateKeyPair().publicKey;

    expect(() => mlKem.encapsulate(publicKey.slice(0, parameters.publicKeyLength - 1))).toThrow(InvalidKeyError);
    expect(() => mlKem.encapsulate(new Uint8Array(parameters.publicKeyLength + 1))).toThrow(InvalidKeyError);
  });

  test('rejects a public key of the other parameter set', () => {
    const others = PARAMETER_SETS.filter(other => other !== parameters);

    for (const other of others) {
      expect(() => mlKem.encapsulate(other.create().generateKeyPair().publicKey)).toThrow(InvalidKeyError);
    }
  });

  test.each([
    ['first coefficient equal to the modulus', (key: Uint8Array) => { key[0] = 0x01; key[1] = (key[1]! & 0xF0) | 0x0D; }],
    ['last coefficient above the modulus',     (key: Uint8Array) => { key[key.length - SEED - 2]! |= 0xF0; key[key.length - SEED - 1] = 0xFF; }],
  ] as const)('rejects a public key with its %s', (_case, corrupt) => {
    const publicKey = mlKem.generateKeyPair().publicKey;

    corrupt(publicKey);

    expect(() => mlKem.encapsulate(publicKey)).toThrow(InvalidKeyError);
  });

  test('accepts any bytes in the seed that ends a public key', () => {
    const publicKey = mlKem.generateKeyPair().publicKey;

    publicKey.fill(0xFF, parameters.publicKeyLength - SEED);

    expect(mlKem.encapsulate(publicKey).getCiphertext().length).toBe(parameters.ciphertextLength);
  });

  describe.each(CURVES)('with %s', (curve, dhLength) => {

    const suite = `${parameters.name}+${curve}_AESGCM_SHA512`;

    test.each(HandshakePattern.values().map(pattern => [pattern.getName(), pattern] as const))('%s has a name that parses back to it', (_pattern, pattern) => {
      const name     = `Noise_${pattern.getNameWith('mlkem')}_${suite}`;
      const protocol = NoiseProtocol.forName(name);

      expect(protocol.getPattern()).toBe(pattern);
      expect(protocol.getName()).toBe(name);
      expect(protocol.getSuite().getPublicKeyLength()).toBe(parameters.publicKeyLength + dhLength);
    });

    test('completes a handshake with messages of the suite\'s lengths', async () => {
      const protocol  = NoiseProtocol.forName(`Noise_NNmlkem_${suite}`);
      const initiator = HandshakeState.create(protocol, Role.INITIATOR);
      const responder = HandshakeState.create(protocol, Role.RESPONDER);
      const first     = await initiator.writeMessage(new Uint8Array(0));

      await responder.readMessage(first);

      const second = await responder.writeMessage(new Uint8Array(0));

      await initiator.readMessage(second);

      expect(first.length).toBe(parameters.publicKeyLength + dhLength);
      expect(second.length).toBe(parameters.ciphertextLength + dhLength + 16);
      expect(initiator.getAction()).toBe(Action.SPLIT);
      expect(hex(initiator.getHandshakeHash())).toBe(hex(responder.getHandshakeHash()));
    });

    test('fails a handshake whose ephemeral key is not reduced', async () => {
      const protocol  = NoiseProtocol.forName(`Noise_NNmlkem_${suite}`);
      const initiator = HandshakeState.create(protocol, Role.INITIATOR);
      const responder = HandshakeState.create(protocol, Role.RESPONDER);
      const message   = await initiator.writeMessage(utf8('payload'));

      message[parameters.publicKeyLength - SEED - 2]! |= 0xF0;
      message[parameters.publicKeyLength - SEED - 1]   = 0xFF;
      await responder.readMessage(message);

      await expect(responder.writeMessage(utf8('payload'))).rejects.toBeInstanceOf(InvalidKeyError);
      expect(responder.getAction()).toBe(Action.FAILED);
    });
  });
});
