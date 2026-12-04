/**
 * Values that must not be printed. Doctor uses this on environment and
 * argv; `verax crypto` applies the same pattern to its rendered report.
 */
export const SECRET_VALUE_RE = /sk-|-----BEGIN|Bearer |eyJ[A-Za-z0-9_-]{10,}\./;
