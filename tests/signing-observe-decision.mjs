/**
 * Runtime state for following a product writer's claims object through
 * sealDecision. Keeps state only for the duration of each sealDecision call
 * (never across calls). Pure JS with no TypeScript dependency.
 */
import { AsyncLocalStorage } from "node:async_hooks";

export const DECISION_RUNTIME_SYM = Symbol.for("verax.signing.observe.decision");

function ownEnumerableKeys(obj) {
  return Reflect.ownKeys(obj).filter((key) => Object.prototype.propertyIsEnumerable.call(obj, key));
}

function snapshotMembers(obj) {
  if (!obj || typeof obj !== "object") return null;
  const entries = [];
  for (const key of ownEnumerableKeys(obj)) {
    entries.push([key, obj[key]]);
  }
  return entries;
}

function matchesSnapshot(snapshot, obj) {
  if (!snapshot || !obj || typeof obj !== "object") return false;
  const keys = ownEnumerableKeys(obj);
  if (keys.length !== snapshot.length) return false;
  for (let i = 0; i < snapshot.length; i += 1) {
    const [key, value] = snapshot[i];
    if (!Object.prototype.propertyIsEnumerable.call(obj, key)) return false;
    if (!Object.is(obj[key], value)) return false;
  }
  return true;
}

function createRuntime() {
  const stack = [];
  const fixtureStore = new AsyncLocalStorage();
  const pendingOutside = [];
  let outsideHandler = null;

  function isDeclaredFixture() {
    return fixtureStore.getStore() === true;
  }

  function emitOutside(writer, declared) {
    if (outsideHandler) outsideHandler(writer, declared);
    else pendingOutside.push({ writer, declared });
  }

  return {
    wrap(build, writerSite) {
      return function observedDecisionBuild(ctx) {
        const claims = build(ctx);
        const top = stack.length > 0 ? stack[stack.length - 1] : null;
        if (!top) {
          emitOutside(writerSite, isDeclaredFixture());
        } else {
          top.builds.push({
            writer: writerSite,
            obj: claims,
            snapshot: snapshotMembers(claims),
          });
        }
        return claims;
      };
    },
    enter(entry) {
      const hasResultOf =
        entry != null &&
        typeof entry === "object" &&
        entry.inputs != null &&
        typeof entry.inputs === "object" &&
        entry.inputs.resultOf !== undefined;
      stack.push({
        builds: [],
        hasResultOf,
        answer: null,
      });
    },
    built(claims) {
      const top = stack.length > 0 ? stack[stack.length - 1] : null;
      if (!top) return claims;
      if (top.builds.length === 0) {
        top.answer = { kind: "fixture" };
      } else {
        const matches = top.builds.filter((item) => item.obj === claims && matchesSnapshot(item.snapshot, claims));
        const writers = [...new Set(matches.map((item) => item.writer))];
        if (writers.length === 1) {
          top.answer = { kind: "product", writer: writers[0], hasResultOf: top.hasResultOf };
        } else if (isDeclaredFixture()) {
          top.answer = { kind: "fixture", declared: true };
        } else {
          top.answer = { kind: "unknown", reason: "decision-writer-unknown" };
        }
      }
      return claims;
    },
    leave() {
      stack.pop();
    },
    currentAnswer() {
      const top = stack.length > 0 ? stack[stack.length - 1] : null;
      if (!top || !top.answer) return null;
      return { ...top.answer };
    },
    asDecisionFixture(fn) {
      return fixtureStore.run(true, fn);
    },
    isDeclaredFixture,
    setOutsideHandler(fn) {
      outsideHandler = fn;
      while (pendingOutside.length > 0) {
        const item = pendingOutside.shift();
        fn(item.writer, item.declared);
      }
    },
  };
}

export function installDecisionRuntime() {
  if (!globalThis[DECISION_RUNTIME_SYM]) {
    globalThis[DECISION_RUNTIME_SYM] = createRuntime();
  }
  return globalThis[DECISION_RUNTIME_SYM];
}

export function currentDecisionAnswer() {
  return installDecisionRuntime().currentAnswer();
}

export function asDecisionFixture(fn) {
  return installDecisionRuntime().asDecisionFixture(fn);
}

export function isDeclaredDecisionFixture() {
  return installDecisionRuntime().isDeclaredFixture();
}

export function setBuildOutsideSealHandler(fn) {
  installDecisionRuntime().setOutsideHandler(fn);
}

export function wrapProductDecisionBuild(build, writerSite) {
  return installDecisionRuntime().wrap(build, writerSite);
}
