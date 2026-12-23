export const DECISION_RUNTIME_EXPR: string;
export const EXPECTED_PLACES: Readonly<Record<string, number>>;

export type ProxyDecisionMatch = {
  file: string;
  canonicalRel: string;
  name: string;
  layer: "src" | "dist";
  expectedPlaces: number;
};

export type ProxyDecisionInsertionResult =
  | { matched: false }
  | {
      matched: true;
      prepared: boolean;
      file: string;
      canonicalRel: string;
      expectedPlaces: number;
      actualPlaces: number;
      reason: string | null;
      source: string;
    };

export function matchProxyDecisionModule(filePath: string): ProxyDecisionMatch | null;
export function loadPlacesTable(placesPath: string): unknown;
export function applyProxyDecisionInsertions(
  filePath: string,
  sourceText: string,
  placesPath: string,
): ProxyDecisionInsertionResult;
