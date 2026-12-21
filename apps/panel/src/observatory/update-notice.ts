/** Answer of GET /api/update, as the status tab draws it. */
export type UpdateNoticeAnswer = {
  enabled: boolean;
  installed: string;
  result?: "ok" | "unreachable" | "unreadable";
  checkedAt?: string;
  latest?: string;
  updateAvailable?: boolean | null;
};

export const UPDATE_VERSION = /^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$/;

export function releaseNotesHref(latest: string): string | null {
  if (!UPDATE_VERSION.test(latest)) return null;
  return `https://github.com/verax-ai/verax/releases/tag/v${latest}`;
}
