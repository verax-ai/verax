/** What runs services says of ours, for tests whose system tools are stand-ins. */
import { systemToolName, type ExecResult } from "../packages/body/src/install.ts";

const ok = (stdout = ""): ExecResult => ({ status: 0, stdout, stderr: "" });

/**
 * The answer of systemd, of launchd or of the Windows scheduler when it is asked for the service, and `null` for every
 * other command. `gone`: it does not know it. `off`: it knows it, and nothing of it runs. `on`: it runs.
 */
export function serviceState(argv: readonly string[], state: "gone" | "off" | "on" = "gone"): ExecResult | null {
  const tool = systemToolName(argv[0] ?? "");
  if (tool === "systemctl" && argv[1] === "show") return ok(`LoadState=${state === "gone" ? "not-found" : "loaded"}\nActiveState=${state === "on" ? "active" : "inactive"}\n`);
  if (tool === "launchctl" && argv[1] === "print") {
    return state === "gone" ? { status: 113, stdout: "", stderr: 'Could not find service "com.verax-ai.body" in domain for system\n' } : ok("state = running\n");
  }
  if (argv.some((arg) => arg.includes("Schedule.Service"))) return ok({ gone: "missing", off: "stopped", on: "present" }[state]);
  return null;
}

/** `sid` and `password`: the account that the task was registered for, and the number of its password. */
export type Task = { there: boolean; enabled: boolean; runs: boolean; sid?: string; password?: number };

/** The Windows scheduler with the task of the service, which a trigger starts again and again while it is not disabled. */
export function taskScheduler(task: Task = { there: true, enabled: true, runs: true }) {
  const asked: string[] = [];
  return {
    task,
    /** The steps that it was told to take, in their order. */
    asked,
    /** `refused`: the step that it does not take. */
    exec: (argv: readonly string[], refused?: string): ExecResult | null => {
      const state = serviceState(argv, !task.there ? "gone" : task.enabled || task.runs ? "on" : "off");
      if (state) return state;
      const step = systemToolName(argv[0] ?? "") === "schtasks" ? ["/DISABLE", "/End", "/Delete"].find((name) => argv.includes(name)) : undefined;
      if (step === undefined) return null;
      asked.push(step);
      if (step === refused) return { status: 1, stdout: "", stderr: `ERROR: ${step} was refused.\n` };
      if (step === "/DISABLE") task.enabled = false;
      if (step === "/End") task.runs = task.enabled;
      if (step === "/Delete") {
        task.there = false;
        delete task.sid;
        delete task.password;
      }
      return ok();
    },
  };
}
