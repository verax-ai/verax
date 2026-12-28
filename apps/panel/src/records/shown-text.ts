/**
 * DISPLAY_ESCAPE_CLASS of @verax-ai/proxy, which a page cannot load. A test
 * holds the two equal, so the panel and the operator door write out the same
 * characters.
 */
export const DISPLAY_ESCAPE_CLASS =
  "\\p{Cc}\\p{Cf}\\p{Zl}\\p{Zp}\\p{Default_Ignorable_Code_Point}\\p{Variation_Selector}" +
  "\\u2800\\u00A0\\u1680\\u2000-\\u200A\\u202F\\u205F\\u3000\\p{M}\\p{Cn}\\p{Co}\\p{Cs}";

const HIDDEN = new RegExp(`[${DISPLAY_ESCAPE_CLASS}]`, "gu");

export const escaped = (text: string): string =>
  text.replace(HIDDEN, (ch) => [...Array(ch.length).keys()].map((i) => `\\u${ch.charCodeAt(i).toString(16).padStart(4, "0")}`).join(""));

/** A word an agent chose, for a line of its own: what draws nothing or turns the text around is written out. */
export const shownText = (value: unknown): string => escaped(String(value).replace(/\\/g, "\\\\"));
