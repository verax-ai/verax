/**
 * What an audit pack names this panel build. Set VITE_VERAX_BUILD when the
 * bundle is produced; otherwise the package version, which is all the source
 * carries.
 */
export const panelBuildStamp: string =
  typeof import.meta.env.VITE_VERAX_BUILD === "string" && import.meta.env.VITE_VERAX_BUILD.trim() !== ""
    ? import.meta.env.VITE_VERAX_BUILD.trim()
    : "panel@0.0.0";
