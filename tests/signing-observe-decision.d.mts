export type DecisionWriterAnswer =
  | { kind: "product"; writer: string; hasResultOf: boolean }
  | { kind: "fixture"; declared?: boolean }
  | { kind: "unknown"; reason: "decision-writer-unknown" };

export const DECISION_RUNTIME_SYM: symbol;

export function installDecisionRuntime(): {
  wrap<T extends (...args: never[]) => unknown>(build: T, writerSite: string): T;
  enter(entry: unknown): void;
  built<T>(claims: T): T;
  leave(): void;
  currentAnswer(): DecisionWriterAnswer | null;
  asDecisionFixture<T>(fn: () => T): T;
  isDeclaredFixture(): boolean;
  setOutsideHandler(fn: (writer: string, declared: boolean) => void): void;
};

export function currentDecisionAnswer(): DecisionWriterAnswer | null;
export function asDecisionFixture<T>(fn: () => T): T;
export function isDeclaredDecisionFixture(): boolean;
export function setBuildOutsideSealHandler(fn: (writer: string, declared: boolean) => void): void;
export function wrapProductDecisionBuild<T extends (...args: never[]) => unknown>(build: T, writerSite: string): T;
