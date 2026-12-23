/**
 * One record per algorithm name the inventory can emit. Row `class` and the
 * CycloneDX algorithm fields are read from here. A field is left off when no
 * primary source gives one value.
 *
 * `nistQuantumSecurityLevel` 0 is the CycloneDX 1.6 value for meeting none of
 * the NIST categories. Ed25519, Ed448, EdDSA, ES256, ES384, RS256, RSASSA-PSS,
 * a named curve, and a named RSA modulus get 0 because Shor's algorithm breaks
 * the elliptic-curve discrete logarithm and integer factorization those keys use
 * (Shor, SIAM J. Comput. 26(5) 1997, https://doi.org/10.1137/S0097539795293172).
 * NIST IR 8105 states that Shor's algorithm breaks RSA, DSA, and ECC
 * (https://nvlpubs.nist.gov/nistpubs/ir/2016/NIST.IR.8105.pdf).
 * SHA-256, SHA-512, and HMAC-SHA256 get no quantum category: the NIST criteria
 * use SHA-256 as a reference target and do not assign these algorithms a category.
 *
 * `cryptoFunctions` is what this program uses the name for, in CycloneDX enum
 * order, not the operation of one row.
 */
export type AlgorithmClass = "classical" | "hybrid" | "post-quantum" | "symmetric-256" | "hash" | "not-applicable";
export type CbomPrimitive = "signature" | "hash" | "mac" | "key-agree" | "kem" | "unknown";
export type CbomFunction = "keygen" | "digest" | "tag" | "sign" | "verify" | "decapsulate";

export type AlgorithmFact = {
  class: AlgorithmClass;
  primitive: CbomPrimitive;
  cryptoFunctions: readonly CbomFunction[];
  parameterSetIdentifier?: string;
  nistQuantumSecurityLevel?: number;
  classicalSecurityLevel?: number;
  oid?: string;
  curve?: string;
  /** Component algorithms, in the order a primary source concatenates them. */
  constituents?: readonly string[];
};

export const ALGORITHM_TABLE: Readonly<Record<string, AlgorithmFact>> = {
  // FIPS 204 Table 1: parameter set ML-DSA-87, claimed security strength category 5.
  // FIPS 204 says that strength is not a single bit count, so classicalSecurityLevel is absent.
  // RFC 9881 section 2: id-ml-dsa-87 = 2.16.840.1.101.3.4.3.19. FIPS 204 does not print this OID.
  // The sign probe generates an ml-dsa-87 key and signs; the verify probe checks the fixed vector.
  // The SHA-512 receipt-pair library functions also accept and verify COSE -50 when called directly.
  "ML-DSA-87": {
    class: "post-quantum",
    primitive: "signature",
    parameterSetIdentifier: "ML-DSA-87",
    cryptoFunctions: ["keygen", "sign", "verify"],
    nistQuantumSecurityLevel: 5,
    oid: "2.16.840.1.101.3.4.3.19",
  },
  // RFC 8410 section 3: id-Ed25519 = 1.3.101.112, for the public key and for the signature.
  // FIPS 186-5 section 7.1: Ed25519 is intended to provide approximately 128 bits.
  // SP 800-57 Part 1 Rev. 5 Table 2: an ECC order in the 256-383 bit band has strength 128.
  // keys.ts and witness.ts generate; record paths sign; ledger, third-party, and receipt -19 verify.
  Ed25519: {
    class: "classical",
    primitive: "signature",
    cryptoFunctions: ["keygen", "sign", "verify"],
    nistQuantumSecurityLevel: 0,
    classicalSecurityLevel: 128,
    oid: "1.3.101.112",
  },
  // RFC 8410 section 3: id-Ed448 = 1.3.101.113.
  // FIPS 186-5 section 7.1: Ed448 is intended to provide approximately 224 bits.
  // SP 800-57 Part 1 Rev. 5 Table 2: an ECC order in the 384-511 bit band has strength 192.
  // Those two sources do not give one classical level, so classicalSecurityLevel is absent.
  // This program does not generate, sign, or verify Ed448.
  Ed448: {
    class: "classical",
    primitive: "signature",
    cryptoFunctions: [],
    nistQuantumSecurityLevel: 0,
    oid: "1.3.101.113",
  },
  // COSE -8 and JOSE EdDSA name the scheme, not one curve. FIPS 186-5 section 7.1 gives
  // Ed25519 about 128 bits and Ed448 about 224. RFC 8410 assigns those curves
  // different OIDs. No parameter set, OID, or classical level is settled for this name.
  // checkpointStatement signs; receipt -8, agent tokens, and passkeys verify.
  // The witness key is generated as Ed25519, so keygen is not listed here.
  EdDSA: {
    class: "classical",
    primitive: "signature",
    cryptoFunctions: ["sign", "verify"],
    nistQuantumSecurityLevel: 0,
  },
  // RFC 7518 section 3.1: ES256 is ECDSA using P-256 and SHA-256.
  // FIPS 186-5 Table 1: a 256-bit n is at least 128 bits. SP 800-57 Table 2: ECC
  // f = 256-383 is strength 128. Table 3: SHA-256 is 128 bits where a signature
  // needs collision resistance. The minimum is 128.
  // RFC 5758 section 3.2: ecdsa-with-SHA256 = 1.2.840.10045.4.3.2. The OID does not encode the curve.
  // init-local and demo generate and sign; receipts, agent tokens, and passkeys verify.
  ES256: {
    class: "classical",
    primitive: "signature",
    cryptoFunctions: ["keygen", "sign", "verify"],
    nistQuantumSecurityLevel: 0,
    classicalSecurityLevel: 128,
    oid: "1.2.840.10045.4.3.2",
  },
  // RFC 7518 section 3.1: ES384 is ECDSA using P-384 and SHA-384. Receipt -35 is pinned
  // to secp384r1. SP 800-57 Table 2: ECC f = 384-511 is strength 192. Table 3:
  // SHA-384 is 192 bits for a signature. RFC 5758 section 3.2: ecdsa-with-SHA384 = 1.2.840.10045.4.3.3.
  // This tree verifies ES384 and does not generate or sign it.
  ES384: {
    class: "classical",
    primitive: "signature",
    cryptoFunctions: ["verify"],
    nistQuantumSecurityLevel: 0,
    classicalSecurityLevel: 192,
    oid: "1.2.840.10045.4.3.3",
  },
  // RFC 7518 section 3.3: RS256 is RSASSA-PKCS1-v1_5 using SHA-256.
  // RFC 8017: sha256WithRSAEncryption = 1.2.840.113549.1.1.11.
  // SP 800-57 Table 2 takes the RSA strength from the modulus. This name does
  // not fix one (agent tokens refuse a key under 2048 bits; a passkey modulus
  // may be 2048 to 8192), so classicalSecurityLevel is absent.
  // Agent tokens and the passkey offer verify. This tree does not generate or sign RS256.
  RS256: {
    class: "classical",
    primitive: "signature",
    cryptoFunctions: ["verify"],
    nistQuantumSecurityLevel: 0,
    oid: "1.2.840.113549.1.1.11",
  },
  // FIPS 180-4: SHA-256 digest length is 256 bits. The CycloneDX 1.6 schema uses
  // "256" as the parameterSetIdentifier example for SHA256.
  // FIPS 204 Algorithm 4 prints id-sha256 = 2.16.840.1.101.3.4.2.1.
  // SP 800-57 Table 3 lists 128 bits for collision resistance and 256 for preimage.
  // The hash rows use both kinds of binding, so classicalSecurityLevel is absent.
  // The hash rows digest.
  "SHA-256": {
    class: "hash",
    primitive: "hash",
    parameterSetIdentifier: "256",
    cryptoFunctions: ["digest"],
    oid: "2.16.840.1.101.3.4.2.1",
  },
  // FIPS 180-4: SHA-512 digest length is 512 bits. The CycloneDX 1.6 schema uses
  // the bit length as parameterSetIdentifier for SHA-2 family hashes.
  // NIST CSOR / RFC 8017 Appendix A.2.4: id-sha512 = 2.16.840.1.101.3.4.2.3.
  // SP 800-57 Table 3 lists 256 bits for collision resistance and 512 for preimage.
  // The hash rows use both kinds of binding, so classicalSecurityLevel is absent.
  // The SHA-512 Merkle tree and receipt inclusion proof rows digest.
  "SHA-512": {
    class: "hash",
    primitive: "hash",
    parameterSetIdentifier: "512",
    cryptoFunctions: ["digest"],
    oid: "2.16.840.1.101.3.4.2.3",
  },
  // SP 800-107 Rev. 1 section 5.3.4: HMAC key strength is min(strength of K, 2C).
  // SHA-256 has C = 256, so 2C = 512. The name is emitted only when the door
  // key is 32 bytes, and the tag is the full digest, so the minimum is 256.
  // RFC 8018 Appendix A.2: id-hmacWithSHA256 = 1.2.840.113549.2.9.
  // The operator door computes the sign-in and enrolment tags.
  "HMAC-SHA256": {
    class: "symmetric-256",
    primitive: "mac",
    cryptoFunctions: ["tag"],
    classicalSecurityLevel: 256,
    oid: "1.2.840.113549.2.9",
  },
  // Node reports an elliptic-curve public key as "ec". That type does not say
  // whether the key signs, agrees, or encrypts, and it does not fix the curve,
  // so the primitive is unknown and no OID or level is set. The class stays
  // classical, as the key row already did for ec and rsa.
  ec: {
    class: "classical",
    primitive: "unknown",
    cryptoFunctions: [],
  },
  // Node reports an RSA public key as "rsa". The modulus is not in the name.
  // Same omission as RS256 for the classical level, and the primitive is not
  // settled, so no NIST category is set either.
  rsa: {
    class: "classical",
    primitive: "unknown",
    cryptoFunctions: [],
  },
  // CycloneDX 1.6 cryptoProperties.oid is the OID of the cryptographic asset.
  // RFC 5480 section 2.1.1: that asset is id-ecPublicKey = 1.2.840.10045.2.1.
  // The named curve is a parameter of that algorithm (section 2.1.1.1) and stays
  // in `curve`. secp256r1 = 1.2.840.10045.3.1.7 is not this field.
  // SP 800-57 Part 1 Rev. 5 Table 2: ECC f = 256-383 is strength 128.
  // RFC 8446 section 4.2.3: in TLS 1.3 an EC P-256 certificate key signs
  // CertificateVerify only with ecdsa_secp256r1_sha256. The probe uses this
  // entry when getProtocol() is TLSv1.3. Any other protocol version keeps
  // the bare P-256 curve.
  "ECDSA-P256": {
    class: "classical",
    primitive: "signature",
    parameterSetIdentifier: "P-256",
    curve: "P-256",
    cryptoFunctions: ["verify"],
    nistQuantumSecurityLevel: 0,
    classicalSecurityLevel: 128,
    oid: "1.2.840.10045.2.1",
  },
  "P-256": {
    class: "classical",
    primitive: "unknown",
    parameterSetIdentifier: "P-256",
    curve: "P-256",
    cryptoFunctions: [],
    nistQuantumSecurityLevel: 0,
    classicalSecurityLevel: 128,
    oid: "1.2.840.10045.2.1",
  },
  // RFC 5480 section 2.1.1: id-ecPublicKey. Section 2.1.1.1 names secp384r1; the curve
  // stays in `curve`. SP 800-57 Table 2: ECC f = 384-511 is strength 192.
  // RFC 8446 section 4.2.3: in TLS 1.3 an EC P-384 certificate key signs
  // CertificateVerify only with ecdsa_secp384r1_sha384. The probe uses this
  // entry when getProtocol() is TLSv1.3. Any other protocol version keeps
  // the bare P-384 curve.
  "ECDSA-P384": {
    class: "classical",
    primitive: "signature",
    parameterSetIdentifier: "P-384",
    curve: "P-384",
    cryptoFunctions: ["verify"],
    nistQuantumSecurityLevel: 0,
    classicalSecurityLevel: 192,
    oid: "1.2.840.10045.2.1",
  },
  "P-384": {
    class: "classical",
    primitive: "unknown",
    parameterSetIdentifier: "P-384",
    curve: "P-384",
    cryptoFunctions: [],
    nistQuantumSecurityLevel: 0,
    classicalSecurityLevel: 192,
    oid: "1.2.840.10045.2.1",
  },
  // RFC 5480 section 2.1.1: id-ecPublicKey. Section 2.1.1.1 names secp521r1; the curve
  // stays in `curve`. SP 800-57 Table 2: ECC f >= 512 is strength 256.
  // RFC 8446 section 4.2.3: in TLS 1.3 an EC P-521 certificate key signs
  // CertificateVerify only with ecdsa_secp521r1_sha512. The probe uses this
  // entry when getProtocol() is TLSv1.3. Any other protocol version keeps
  // the bare P-521 curve.
  "ECDSA-P521": {
    class: "classical",
    primitive: "signature",
    parameterSetIdentifier: "P-521",
    curve: "P-521",
    cryptoFunctions: ["verify"],
    nistQuantumSecurityLevel: 0,
    classicalSecurityLevel: 256,
    oid: "1.2.840.10045.2.1",
  },
  "P-521": {
    class: "classical",
    primitive: "unknown",
    parameterSetIdentifier: "P-521",
    curve: "P-521",
    cryptoFunctions: [],
    nistQuantumSecurityLevel: 0,
    classicalSecurityLevel: 256,
    oid: "1.2.840.10045.2.1",
  },
  // RFC 8017 Appendix A.1: rsaEncryption = 1.2.840.113549.1.1.1.
  // SP 800-57 Part 1 Rev. 5 Table 2: a 2048-bit modulus has strength 112.
  "RSA-2048": {
    class: "classical",
    primitive: "unknown",
    parameterSetIdentifier: "2048",
    cryptoFunctions: [],
    nistQuantumSecurityLevel: 0,
    classicalSecurityLevel: 112,
    oid: "1.2.840.113549.1.1.1",
  },
  // SP 800-57 Table 2: a 3072-bit modulus has strength 128.
  "RSA-3072": {
    class: "classical",
    primitive: "unknown",
    parameterSetIdentifier: "3072",
    cryptoFunctions: [],
    nistQuantumSecurityLevel: 0,
    classicalSecurityLevel: 128,
    oid: "1.2.840.113549.1.1.1",
  },
  // SP 800-57 Table 2: a 7680-bit modulus has strength 192.
  "RSA-7680": {
    class: "classical",
    primitive: "unknown",
    parameterSetIdentifier: "7680",
    cryptoFunctions: [],
    nistQuantumSecurityLevel: 0,
    classicalSecurityLevel: 192,
    oid: "1.2.840.113549.1.1.1",
  },
  // SP 800-57 Table 2: a 15360-bit modulus has strength 256.
  "RSA-15360": {
    class: "classical",
    primitive: "unknown",
    parameterSetIdentifier: "15360",
    cryptoFunctions: [],
    nistQuantumSecurityLevel: 0,
    classicalSecurityLevel: 256,
    oid: "1.2.840.113549.1.1.1",
  },
  // RFC 8017 Appendix A.2.3 and Appendix C: id-RSASSA-PSS = 1.2.840.113549.1.1.10.
  // The modulus and the hash are not fixed by this name, so classicalSecurityLevel
  // is absent. The modulus length, when the certificate states it, stays on the row.
  // The TLS client verifies the server handshake signature with this key.
  "RSASSA-PSS": {
    class: "classical",
    primitive: "signature",
    cryptoFunctions: ["verify"],
    nistQuantumSecurityLevel: 0,
    oid: "1.2.840.113549.1.1.10",
  },
  // RFC 7748 section 5: X25519 is the Diffie-Hellman function on the Montgomery
  // curve section 4.1 calls "curve25519". Section 7: a brute-force attack is
  // slightly under the 128-bit level, so there is no single classical bit count.
  // RFC 7748 and RFC 8410 assign no NIST category. RFC 8410 section 3:
  // id-X25519 = 1.3.101.110. The TLS client generates the ephemeral share.
  X25519: {
    class: "classical",
    primitive: "key-agree",
    cryptoFunctions: ["keygen"],
    oid: "1.3.101.110",
    curve: "curve25519",
  },
  // FIPS 203 section 8: parameter set ML-KEM-768 is security category 3, and that
  // strength is not one bit count, so classicalSecurityLevel is absent.
  // FIPS 203 does not print an OID. RFC 9935 section 3: id-alg-ml-kem-768 =
  // 2.16.840.1.101.3.4.4.2. RFC 10024 section 4.1: the TLS client sends this
  // encapsulation key and decapsulates it.
  "ML-KEM-768": {
    class: "post-quantum",
    primitive: "kem",
    parameterSetIdentifier: "ML-KEM-768",
    cryptoFunctions: ["keygen", "decapsulate"],
    nistQuantumSecurityLevel: 3,
    oid: "2.16.840.1.101.3.4.4.2",
  },
  // RFC 10024 section 7.1 registers the TLS group X25519MLKEM768 as X25519 ECDH
  // combined with ML-KEM-768. Section 4.1: the client share is the ML-KEM-768
  // encapsulation key concatenated with the X25519 ephemeral share, and the
  // client decapsulates. The RFC assigns this group no NIST category, ASN.1 OID,
  // curve, or bit strength. Category 3 is the ML-KEM-768 value above. The CBOM
  // points this asset at those two algorithms with a CycloneDX 1.6 dependency.
  X25519MLKEM768: {
    class: "hybrid",
    primitive: "key-agree",
    cryptoFunctions: ["keygen", "decapsulate"],
    constituents: ["ML-KEM-768", "X25519"],
  },
};

/** The record for a name this table knows. */
export function algorithmFact(name: string): AlgorithmFact | undefined {
  return ALGORITHM_TABLE[name];
}

/** Inventory class for a named algorithm. Unknown names and null stay null. */
export function classForAlgorithm(name: string | null): AlgorithmClass | null {
  if (name === null) return null;
  return ALGORITHM_TABLE[name]?.class ?? null;
}
