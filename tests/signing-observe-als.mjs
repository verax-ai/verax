import { AsyncLocalStorage } from "node:async_hooks";

export const joseCallStore = new AsyncLocalStorage();

export function currentJoseStack() {
  return joseCallStore.getStore()?.stack ?? "";
}

export function runWithJoseStack(stack, fn) {
  return joseCallStore.run({ stack }, fn);
}
