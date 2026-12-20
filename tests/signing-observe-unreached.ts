/**
 * Direct signing sites the static scanner finds and the unit run does not
 * observe. Each entry names the site and the reason no test reaches it.
 * An empty list means every scanned direct site was observed.
 */
export type UnreachedSite = {
  path: string;
  line: number;
  column: number;
  reason: string;
};

export const UNREACHED_DIRECT_SITES: readonly UnreachedSite[] = [];
