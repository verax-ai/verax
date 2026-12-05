# ML-DSA-87 public verification vector

Generated locally with Node 24.22.1 and OpenSSL 3.5.9.
node:crypto generateKeyPairSync('ml-dsa-87') created an ephemeral key, sign(null, message, privateKey) signed the UTF-8 message in ml-dsa-87-public.json, and the private key was discarded.
The fixture and packages/body/src/crypto-ml-dsa-vector.ts hold only the public SPKI DER and the signature.
A verify of that signature over the original message succeeds, and the same signature over the message with the first byte flipped does not.
SHA-256 of the SPKI DER: 1558ee8a8774d39b177af2ccb532552652981f78fa490f6f73ee9e73046f7275
SHA-256 of the signature: 0eac00679e6fb52e75a153994d22e8db8a8645cc673ecea96aa1478d5b94f66d
