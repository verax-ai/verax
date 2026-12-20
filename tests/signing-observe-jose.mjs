/**
 * jose entry wrapper. The repository call position is captured here, before
 * jose awaits and reaches crypto.subtle, and carried with AsyncLocalStorage.
 */
import {
  CompactEncrypt,
  CompactSign,
  EmbeddedJWK,
  EncryptJWT,
  FlattenedEncrypt,
  FlattenedSign,
  GeneralEncrypt,
  GeneralSign,
  SignJWT,
  UnsecuredJWT,
  base64url,
  calculateJwkThumbprint,
  calculateJwkThumbprintUri,
  compactDecrypt,
  compactVerify as compactVerifyOrig,
  createLocalJWKSet,
  createRemoteJWKSet,
  cryptoRuntime,
  customFetch,
  decodeJwt,
  decodeProtectedHeader,
  errors,
  exportJWK,
  exportPKCS8,
  exportSPKI,
  flattenedDecrypt,
  flattenedVerify as flattenedVerifyOrig,
  generalDecrypt,
  generalVerify as generalVerifyOrig,
  generateKeyPair,
  generateSecret,
  importJWK,
  importPKCS8,
  importSPKI,
  importX509,
  jwksCache,
  jwtDecrypt,
  jwtVerify as jwtVerifyOrig,
} from "jose";
import { runWithJoseStack } from "./signing-observe-als.mjs";

function captureStack() {
  return new Error("signing-observe-jose").stack ?? "";
}

function wrapAsync(original) {
  return function wrapped(...args) {
    return runWithJoseStack(captureStack(), () => original.apply(this, args));
  };
}

SignJWT.prototype.sign = wrapAsync(SignJWT.prototype.sign);
CompactSign.prototype.sign = wrapAsync(CompactSign.prototype.sign);
FlattenedSign.prototype.sign = wrapAsync(FlattenedSign.prototype.sign);
GeneralSign.prototype.sign = wrapAsync(GeneralSign.prototype.sign);

export async function jwtVerify(...args) {
  return runWithJoseStack(captureStack(), () => jwtVerifyOrig(...args));
}
export async function compactVerify(...args) {
  return runWithJoseStack(captureStack(), () => compactVerifyOrig(...args));
}
export async function flattenedVerify(...args) {
  return runWithJoseStack(captureStack(), () => flattenedVerifyOrig(...args));
}
export async function generalVerify(...args) {
  return runWithJoseStack(captureStack(), () => generalVerifyOrig(...args));
}

export {
  CompactEncrypt,
  CompactSign,
  EmbeddedJWK,
  EncryptJWT,
  FlattenedEncrypt,
  FlattenedSign,
  GeneralEncrypt,
  GeneralSign,
  SignJWT,
  UnsecuredJWT,
  base64url,
  calculateJwkThumbprint,
  calculateJwkThumbprintUri,
  compactDecrypt,
  createLocalJWKSet,
  createRemoteJWKSet,
  cryptoRuntime,
  customFetch,
  decodeJwt,
  decodeProtectedHeader,
  errors,
  exportJWK,
  exportPKCS8,
  exportSPKI,
  flattenedDecrypt,
  generalDecrypt,
  generateKeyPair,
  generateSecret,
  importJWK,
  importPKCS8,
  importSPKI,
  importX509,
  jwksCache,
  jwtDecrypt,
};
