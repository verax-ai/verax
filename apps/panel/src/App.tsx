import { Panel } from "./Panel.tsx";
import type { PanelSession } from "./panel-session.ts";
import { authorizedFetch, beginSession, restartCodeFlow, sessionIssueError, sessionScopes } from "./session.ts";

/** The development page: a session from the issuer the body names, by the code flow. */
export const devSession: PanelSession = {
  begin: beginSession,
  issue: sessionIssueError,
  fetch: authorizedFetch,
  scopes: sessionScopes,
  attended: () => false,
  signIn: () => void restartCodeFlow(),
  healthPath: "/healthz",
  ownListener: false,
  reconcilePath: "/reconcile-report.json",
  sampleHref: "?demo=1",
};

export function App() {
  return <Panel session={devSession} />;
}
