export async function resolve(specifier, context, nextResolve) {
  const parent = String(context.parentURL ?? "");
  if (specifier === "jose" && !parent.includes("signing-observe-jose")) {
    return { url: new URL("./signing-observe-jose.mjs", import.meta.url).href, shortCircuit: true };
  }
  return nextResolve(specifier, context);
}
