/**
 * Observation variables that a child must keep when a test strips `VERAX_*`.
 * The preload reads only `VERAX_SIGNING_OBSERVE_DIR`. The run directory is
 * copied into `VERAX_SIGNING_OBSERVE_RUN_DIR` so a capture test can point
 * `VERAX_SIGNING_OBSERVE_DIR` at a directory of its own and still dual-write
 * product records into the unit run.
 */
export const SIGNING_OBSERVE_ENV_KEYS = [
  "VERAX_SIGNING_OBSERVE_DIR",
  "VERAX_SIGNING_OBSERVE_NESTED",
  "VERAX_SIGNING_OBSERVE_RUN_DIR",
  "VERAX_SIGNING_OBSERVE_KEEP",
] as const;

export function isSigningObserveEnvKey(key: string): boolean {
  const upper = key.toUpperCase();
  return SIGNING_OBSERVE_ENV_KEYS.some((item) => item === upper);
}

export function keepSigningObserveEnv(
  env: NodeJS.ProcessEnv,
  from: NodeJS.ProcessEnv = process.env,
): NodeJS.ProcessEnv {
  for (const key of SIGNING_OBSERVE_ENV_KEYS) {
    const value = from[key];
    if (value !== undefined) env[key] = value;
  }
  return env;
}

export function stripVeraxEnvKeepingObserve(
  env: NodeJS.ProcessEnv,
  from: NodeJS.ProcessEnv = process.env,
): NodeJS.ProcessEnv {
  for (const key of Object.keys(env)) {
    if (key.toUpperCase().startsWith("VERAX_") && !isSigningObserveEnvKey(key)) delete env[key];
  }
  return keepSigningObserveEnv(env, from);
}
