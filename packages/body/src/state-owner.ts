import { lstatSync, realpathSync } from "node:fs";
import { userInfo } from "node:os";

type Seen = { uid: number; gid: number; isDirectory: boolean };

/** What the change of account asks of the process and the disk. Tests stand in for it. */
export type AccountSys = {
  platform: NodeJS.Platform;
  getuid?: () => number;
  getgid?: () => number;
  setgroups?: (groups: number[]) => void;
  initgroups?: (uid: number, gid: number) => void;
  setgid?: (gid: number) => void;
  setuid?: (uid: number) => void;
  /** lstat: a link is seen as a link, not as what it points at. Null when there is nothing there. */
  look: (path: string) => Seen | null;
};

/** What is at the path itself. A link is a link here, whatever it points at. */
export function lookWithoutFollowing(path: string): Seen | null {
  try {
    const st = lstatSync(path);
    return { uid: st.uid, gid: st.gid, isDirectory: st.isDirectory() };
  } catch {
    return null;
  }
}

export const realAccountSys: AccountSys = {
  platform: process.platform,
  getuid: process.getuid?.bind(process),
  getgid: process.getgid?.bind(process),
  setgroups: process.setgroups?.bind(process),
  // Node has it on every POSIX system; its type is missing.
  initgroups: (process as { initgroups?: (uid: number, gid: number) => void }).initgroups?.bind(process),
  setgid: process.setgid?.bind(process),
  setuid: process.setuid?.bind(process),
  look: lookWithoutFollowing,
};

/**
 * Groups first, then the group, then the user: after the last one there is no way back. Null when it
 * held. The groups are the account's own, since its keys can lie in a directory only one of them
 * opens; an account the system has no name for gets the one group.
 */
export function becomeOwner(sys: AccountSys, uid: number, gid: number): string | null {
  if (!sys.setgroups || !sys.setgid || !sys.setuid || !sys.getuid || !sys.getgid) return "cannot-change-account";
  try {
    try {
      if (sys.initgroups) sys.initgroups(uid, gid);
      else sys.setgroups([gid]);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "ERR_UNKNOWN_CREDENTIAL") throw err;
      sys.setgroups([gid]);
    }
    sys.setgid(gid);
    sys.setuid(uid);
  } catch {
    return "cannot-change-account";
  }
  return sys.getuid() === uid && sys.getgid() === gid ? null : "account-did-not-change";
}

let typedBy: string | undefined;

/** The account that typed the command, for the record. It stays that one after the command became the owner. */
export function invokedBy(): string {
  if (typedBy === undefined) {
    try {
      typedBy = userInfo().username || "unknown";
    } catch {
      typedBy = "unknown";
    }
  }
  return typedBy;
}

/** Nobody is in it. For a directory whose group is root's. */
const NO_GROUP = 65534;

/**
 * A command that writes in a state directory writes as the account the body runs as. What root
 * wrote there would be root's: the body could not read it, and a link that account puts at a
 * name would take root's write somewhere else. So root becomes the owner of the directory first,
 * and stays it until the process ends. The reason it could not, or null.
 *
 * Root stays root when the directory is root's, and when the person at the keyboard says with
 * VERAX_ROOT_BODY=1 that the body runs as root in a directory of another account, as in a container
 * with a directory of the host. Nothing in the directory can say it: its owner decides what is
 * there. Where there is no directory the command says so itself.
 */
export function actAsOwner(stateDir: string, sys: AccountSys = realAccountSys): string | null {
  if (sys.platform === "win32" || sys.getuid?.() !== 0 || process.env.VERAX_ROOT_BODY === "1") return null;
  let dir: string;
  try {
    dir = realpathSync(stateDir);
  } catch {
    return null;
  }
  const seen = sys.look(dir);
  if (!seen?.isDirectory || seen.uid === 0) return null;
  invokedBy();
  return becomeOwner(sys, seen.uid, seen.gid === 0 ? NO_GROUP : seen.gid);
}
