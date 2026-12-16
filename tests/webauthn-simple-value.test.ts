import { strict as assert } from "node:assert";
import { generateKeyPairSync } from "node:crypto";
import { describe, it } from "node:test";

import { isoBase64URL } from "@simplewebauthn/server/helpers";

import {
  coseKeyToPublicKey,
  storedCoseKeyAlgorithm,
  verifyAssertion,
  verifyRegistration,
  type RegistrationVerdict,
} from "../packages/body/src/webauthn-verify.ts";
import {
  assertWithSoftwarePasskey,
  attestedAuthData,
  mintSoftwarePasskey,
  registrationFrom,
  type SoftwarePasskey,
} from "./software-passkey.ts";

/**
 * @cedulon/cose 0.22.0 decodes a two-byte CBOR simple value (32..255, such as
 * simple(59), the SD-CWT redacted-claim key) as `{ $simple }`, where 0.21.0
 * refused it as `cbor-unsupported`. A passkey is how an operator signs in and
 * approves, so the credential readers keep refusing a key, an attestation
 * object or an extensions map that holds one. An integer in the same place is
 * still read: the simple value is what is refused, not the extra label.
 */
const ORIGIN = "https://door.example";
const RP_ID = "door.example";
const CHALLENGE = "c2ltcGxlLXZhbHVlLWNoYWxsZW5nZQ";

const UP = 0x01;
const UV = 0x04;
const AT = 0x40;
const ED = 0x80;

/** simple(59), two bytes. */
const SIMPLE = Buffer.from([0xf8, 0x3b]);

/** A definite map of entries already encoded and given in deterministic key order. */
function cborMapOf(entries: Buffer[]): Buffer {
  return Buffer.concat([Buffer.from([0xa0 + entries.length]), ...entries]);
}

function okpEntries(x: Buffer): { kty: Buffer; alg: Buffer; crv: Buffer; x: Buffer } {
  return {
    kty: Buffer.from([0x01, 0x01]),
    alg: Buffer.from([0x03, 0x27]),
    crv: Buffer.from([0x20, 0x06]),
    x: Buffer.concat([Buffer.from([0x21, 0x58, 0x20]), x]),
  };
}

function ed25519X(): Buffer {
  const { publicKey } = generateKeyPairSync("ed25519");
  return Buffer.from((publicKey.export({ format: "jwk" }) as { x: string }).x, "base64url");
}

function p256XY(): { x: Buffer; y: Buffer } {
  const { publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const jwk = publicKey.export({ format: "jwk" }) as { x: string; y: string };
  return { x: Buffer.from(jwk.x, "base64url"), y: Buffer.from(jwk.y, "base64url") };
}

/** An Ed25519 COSE_Key whose label 5 holds `extra`, in deterministic order. */
function okpWithLabel5(x: Buffer, extra: Buffer): string {
  const e = okpEntries(x);
  return cborMapOf([e.kty, e.alg, Buffer.concat([Buffer.from([0x05]), extra]), e.crv, e.x]).toString("base64url");
}

/** A P-256 COSE_Key whose label 5 holds `extra`, in deterministic order. */
function ec2WithLabel5(x: Buffer, y: Buffer, extra: Buffer): string {
  return cborMapOf([
    Buffer.from([0x01, 0x02]),
    Buffer.from([0x03, 0x26]),
    Buffer.concat([Buffer.from([0x05]), extra]),
    Buffer.from([0x20, 0x01]),
    Buffer.concat([Buffer.from([0x21, 0x58, 0x20]), x]),
    Buffer.concat([Buffer.from([0x22, 0x58, 0x20]), y]),
  ]).toString("base64url");
}

/** The OKP key of a software passkey with label 5 holding `extra`. */
function passkeyKeyWithLabel5(passkey: SoftwarePasskey, extra: Buffer): string {
  const x = Buffer.from(passkey.publicKeyCose).subarray(-32);
  return okpWithLabel5(x, extra);
}

function verifyEnrolment(response: unknown): RegistrationVerdict {
  return verifyRegistration({
    response: response as Parameters<typeof verifyRegistration>[0]["response"],
    expectedChallenge: CHALLENGE,
    expectedOrigins: [ORIGIN],
    rpId: RP_ID,
  });
}

function reason(verdict: RegistrationVerdict): string {
  return verdict.ok ? "ok" : verdict.reason;
}

/** The answer `registrationFrom` builds, with one more member, "x": `value`, ahead of "fmt". */
function withAttestationMember(response: ReturnType<typeof registrationFrom>, value: Buffer) {
  const object = isoBase64URL.toBuffer(response.response.attestationObject);
  assert.equal(object[0], 0xa3, "the fixture attestation object is a three-member map");
  const grown = Buffer.concat([Buffer.from([0xa4, 0x61, 0x78]), value, Buffer.from(object.subarray(1))]);
  return { ...response, response: { ...response.response, attestationObject: isoBase64URL.fromBuffer(new Uint8Array(grown)) } };
}

/** { "credProtect": value } */
function extensionsWith(value: Buffer): Uint8Array {
  return new Uint8Array(Buffer.concat([Buffer.from([0xa1, 0x6b]), Buffer.from("credProtect", "utf8"), value]));
}

describe("a CBOR simple value in a credential stays refused", () => {
  it("S1 a stored key that holds a simple value is not a key, read as stored or as a new enrolment; an integer there is", () => {
    const x = ed25519X();
    const xy = p256XY();
    // The same labels with an integer: the refusal is the simple value, not the extra label.
    const okpInteger = okpWithLabel5(x, Buffer.from([0x07]));
    const ec2Integer = ec2WithLabel5(xy.x, xy.y, Buffer.from([0x07]));
    assert.ok(coseKeyToPublicKey(okpInteger, { storedKey: true }));
    assert.ok(coseKeyToPublicKey(okpInteger));
    assert.equal(storedCoseKeyAlgorithm(okpInteger), -8);
    assert.ok(coseKeyToPublicKey(ec2Integer, { storedKey: true }));
    assert.equal(storedCoseKeyAlgorithm(ec2Integer), -7);
    const refused = {
      "Ed25519, label 5 is simple(59)": okpWithLabel5(x, SIMPLE),
      "P-256, label 5 is simple(59)": ec2WithLabel5(xy.x, xy.y, SIMPLE),
      "Ed25519, label 5 is simple(255)": okpWithLabel5(x, Buffer.from([0xf8, 0xff])),
      "Ed25519, label 5 is [simple(59)]": okpWithLabel5(x, Buffer.concat([Buffer.from([0x81]), SIMPLE])),
      "Ed25519, label 5 is { simple(59): 1 }": okpWithLabel5(x, Buffer.concat([Buffer.from([0xa1]), SIMPLE, Buffer.from([0x01])])),
    };
    for (const [name, key] of Object.entries(refused)) {
      assert.equal(coseKeyToPublicKey(key, { storedKey: true }), null, `stored: ${name}`);
      assert.equal(coseKeyToPublicKey(key), null, `enrolment: ${name}`);
      assert.equal(storedCoseKeyAlgorithm(key), null, `algorithm: ${name}`);
    }
    const okp = okpEntries(x);
    const simpleLabel = cborMapOf([okp.kty, okp.alg, okp.crv, okp.x, Buffer.concat([SIMPLE, Buffer.from([0x01])])]).toString("base64url");
    assert.equal(coseKeyToPublicKey(simpleLabel, { storedKey: true }), null, "a simple value as a label");
    assert.equal(storedCoseKeyAlgorithm(simpleLabel), null, "a simple value as a label");
  });

  it("S2 a sign-in signed by the passkey does not verify against a stored key that holds a simple value", () => {
    const passkey = mintSoftwarePasskey("Ed25519");
    const assertion = () => assertWithSoftwarePasskey(passkey, { challenge: CHALLENGE, rpID: RP_ID, origin: ORIGIN });
    const against = (publicKeyCose: string) =>
      verifyAssertion({ response: assertion(), expectedChallenge: CHALLENGE, expectedOrigins: [ORIGIN], rpId: RP_ID, publicKeyCose });
    assert.deepEqual(against(passkeyKeyWithLabel5(passkey, SIMPLE)), { ok: false, reason: "public-key" });
    assert.equal(against(passkeyKeyWithLabel5(passkey, Buffer.from([0x07]))).ok, true);
    assert.equal(against(isoBase64URL.fromBuffer(passkey.publicKeyCose.slice())).ok, true);
  });

  it("S3 an enrolment whose attestation object holds a simple value is refused as the attestation", () => {
    const passkey = mintSoftwarePasskey();
    const plain = registrationFrom(passkey.id, attestedAuthData(passkey, RP_ID), { challenge: CHALLENGE, origin: ORIGIN });
    assert.equal(reason(verifyEnrolment(plain)), "ok");
    assert.equal(reason(verifyEnrolment(withAttestationMember(plain, Buffer.from([0x07])))), "ok");
    assert.equal(reason(verifyEnrolment(withAttestationMember(plain, SIMPLE))), "attestation");
  });

  it("S4 an enrolment whose extensions map holds a simple value is refused as the extensions", () => {
    const passkey = mintSoftwarePasskey();
    const enrol = (extensions: Uint8Array) =>
      verifyEnrolment(
        registrationFrom(passkey.id, attestedAuthData(passkey, RP_ID, { flags: UP | UV | AT | ED, afterKey: extensions }), {
          challenge: CHALLENGE,
          origin: ORIGIN,
        }),
      );
    assert.equal(reason(enrol(extensionsWith(Buffer.from([0x02])))), "ok");
    assert.equal(reason(enrol(extensionsWith(SIMPLE))), "extensions");
  });
});
