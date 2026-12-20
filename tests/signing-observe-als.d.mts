export const joseCallStore: import("node:async_hooks").AsyncLocalStorage<{ stack: string }>;
export function currentJoseStack(): string;
export function runWithJoseStack<T>(stack: string, fn: () => T): T;
