/**
 * What a person gives an agent's client so that it calls this body.
 * `verax init`, `verax install` and the operator panel all show it, so it is
 * made here once. It names the token's file and never holds the token: the
 * shell reads the file when the command is run.
 *
 * This file imports nothing, because the panel's page is built with it too.
 */
export type ConnectText = {
  /** Claude Code, typed in a POSIX shell. */
  sh: string;
  /** Claude Code, typed in PowerShell. */
  powershell: string;
  /** Cursor, and any client that reads an `mcp.json`. */
  json: string;
};

/** POSIX single quotes: `'` is `'\''`. */
export function shQuoted(value: string): string {
  return `'${value.replaceAll("'", "'\\''")}'`;
}

/** PowerShell single quotes: `'` is `''`, and the four typographic ones end a string there as `'` does. */
export function psQuoted(value: string): string {
  return `'${value.replace(/['\u2018-\u201b]/g, "$&$&")}'`;
}

export function connectText(mcpUrl: string, tokenFile: string): ConnectText {
  const add = (token: string): string => `claude mcp add --transport http verax ${mcpUrl} --header "Authorization: Bearer $(${token})"`;
  return {
    sh: add(`cat ${shQuoted(tokenFile)}`),
    powershell: add(`Get-Content -Raw ${psQuoted(tokenFile)}`),
    json: `{
  "mcpServers": {
    "verax": {
      "url": "${mcpUrl}",
      "headers": { "Authorization": "Bearer <token from your issuer>" }
    }
  }
}`,
  };
}
