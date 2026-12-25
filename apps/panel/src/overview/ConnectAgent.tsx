import { useState } from "react";

import { connectText, type ConnectText } from "../../../../packages/body/src/connect-text.ts";
import type { Copy } from "../copy.ts";
import { fillCopy } from "../fill.ts";

/** Where an agent calls this body and where its token is, as /api/health tells it. Either can be unknown. */
export type Connect = { mcpUrl: string | null; tokenFile: string | null };

const CLIENTS: readonly { id: keyof ConnectText; copy: string }[] = [
  { id: "powershell", copy: "connect.powershell" },
  { id: "sh", copy: "connect.sh" },
  { id: "json", copy: "connect.json" },
];

const onWindows = (): boolean => /windows/i.test(navigator.userAgent);

/**
 * The text a person gives their agent's client. It names the token's file: the
 * token itself is not on this page, because the body never read it to anybody.
 */
export function ConnectAgent({ copy, connect }: { copy: Copy; connect: Connect | undefined }) {
  const [client, setClient] = useState<keyof ConnectText>(() => (onWindows() ? "powershell" : "sh"));
  const [copied, setCopied] = useState<"yes" | "no" | null>(null);
  if (!connect?.mcpUrl) return <p data-testid="connect-elsewhere">{copy["connect.elsewhere"]}</p>;
  if (connect.tokenFile === null) {
    return (
      <p data-testid="connect-no-file">
        {copy["connect.noFile"]} <code>{connect.mcpUrl}</code>
      </p>
    );
  }
  const text = connectText(connect.mcpUrl, connect.tokenFile)[client];
  return (
    <div className="connect" data-testid="connect">
      <div className="choice" role="group" aria-label={copy["connect.which"]}>
        {CLIENTS.map((row) => (
          <button
            key={row.id}
            type="button"
            className="focusable"
            aria-pressed={client === row.id}
            onClick={() => {
              setClient(row.id);
              setCopied(null);
            }}
          >
            {copy[row.copy]}
          </button>
        ))}
      </div>
      <p>{copy[client === "json" ? "connect.json.how" : "connect.how"]}</p>
      <pre tabIndex={0} data-testid="connect-text">
        {text}
      </pre>
      <button
        type="button"
        className="focusable primary"
        onClick={() => {
          setCopied(null);
          navigator.clipboard.writeText(text).then(
            () => setCopied("yes"),
            () => setCopied("no"),
          );
        }}
      >
        {copy["connect.copy"]}
      </button>
      {copied !== null ? <span role="status"> {copy[copied === "yes" ? "connect.copied" : "connect.notCopied"]}</span> : null}
      <p className="muted">
        {client === "json" ? fillCopy(copy["connect.json.token"]!, { file: connect.tokenFile }) : copy["connect.token"]}
      </p>
    </div>
  );
}
