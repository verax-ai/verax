import { browserSupportsWebAuthn } from "@simplewebauthn/browser";
import { useCallback, useEffect, useLayoutEffect, useRef, useState, useSyncExternalStore, type FormEvent, type ReactNode } from "react";
import { flushSync } from "react-dom";

import { panelCopy } from "../copy.ts";
import { fillCopy } from "../fill.ts";
import { LANGS, readLang, writeLang } from "../lang.ts";
import { Panel } from "../Panel.tsx";
import { SampleLink } from "../records/SampleLink.tsx";
import { askDoor, enrollPasskey, signInWithPasskey, type Asked, type Refusal } from "./door.ts";
import { openDoorSession, type DoorSession, type EndReason } from "./session.ts";

const WARN_MS = 120_000;

/** What the screen tells: something that went right, or why something did not. */
type Said = { ok: string } | Refusal | null;

/** The set-up screen opens for the first passkey, and again when none is left in use. */
type SetupAt = "setup" | "none-left";

type View = { at: "asking" } | { at: Asked; said: Said } | { at: "open"; session: DoorSession };

/**
 * The packaged page: a sign-in screen, or the panel, and never both.
 *
 * When a session ends the whole panel is taken off the page, with whatever it
 * held open: a record, the black box, an approval that was asked about. The
 * next session mounts a new one. Nothing is cleared field by field, so there
 * is no field to forget.
 */
export function DoorRoot() {
  const [view, setView] = useState<View>({ at: "asking" });
  const [busy, setBusy] = useState(false);
  const [, setLang] = useState(readLang());
  const copy = panelCopy();

  const ask = useCallback(async () => {
    setView({ at: "asking" });
    setView({ at: await askDoor(), said: null });
  }, []);
  useEffect(() => {
    void ask();
  }, [ask]);

  const ended = useCallback((reason: EndReason) => {
    // Off the page before anything else runs, not at React's next turn.
    flushSync(() => setView(reason === "no-operator" ? { at: "none-left", said: null } : { at: "signin", said: { ok: `door.ended.${reason}` } }));
  }, []);

  /** One thing at a time: every button that starts one is off until it is done. */
  const once = async (work: () => Promise<View>) => {
    setBusy(true);
    try {
      setView(await work());
    } finally {
      setBusy(false);
    }
  };

  const signIn = () =>
    once(async () => {
      const out = await signInWithPasskey();
      if ("ask" in out) return { at: out.ask, said: null };
      if (!("token" in out)) return { at: "signin", said: out };
      try {
        return { at: "open", session: await openDoorSession(out.token, ended) };
      } catch {
        return { at: "signin", said: { why: "door.silent" } };
      }
    });

  const enroll = (from: SetupAt, code: string) =>
    once(async () => {
      const out = await enrollPasskey(code);
      return out === null ? { at: "signin", said: { ok: "door.enrolled" } } : { at: from, said: out };
    });

  if (view.at === "open") return <Panel session={view.session} bar={<SessionBar session={view.session} />} />;

  return (
    <main className="door" aria-busy={busy}>
      <header className="door-top">
        <strong>Verax</strong>
        <span role="group" aria-label={copy["door.language"]}>
          {LANGS.map((lang) => (
            <button
              key={lang}
              type="button"
              className="focusable"
              aria-pressed={lang === readLang()}
              onClick={() => {
                writeLang(lang);
                setLang(lang);
              }}
            >
              {lang.toUpperCase()}
            </button>
          ))}
        </span>
      </header>
      {view.at === "asking" ? <p role="status">{copy["door.asking"]}</p> : null}
      {view.at === "silent" ? (
        <Screen key="silent" title={copy["door.silent.title"]} said={view.said}>
          <p>{copy["door.silent.how"]}</p>
          <button type="button" className="focusable door-go" onClick={() => void ask()}>
            {copy["door.retry"]}
          </button>
        </Screen>
      ) : null}
      {view.at === "signin" ? (
        <Screen key="signin" title={copy["door.signin.title"]} said={view.said}>
          <p>{copy["door.signin.how"]}</p>
          <Passkey>
            <button type="button" className="focusable door-go" disabled={busy} onClick={() => void signIn()}>
              {copy[busy ? "door.waiting" : "door.signin"]}
            </button>
          </Passkey>
          <button type="button" className="focusable door-other" disabled={busy} onClick={() => setView({ at: "setup", said: null })}>
            {copy["door.another"]}
          </button>
        </Screen>
      ) : null}
      {view.at === "setup" || view.at === "none-left" ? (
        <Setup key="setup" at={view.at} said={view.said} busy={busy} onCode={(at, code) => void enroll(at, code)} />
      ) : null}
      {view.at === "asking" ? null : <SampleLink copy={copy} href="?demo=1" />}
    </main>
  );
}

function Screen({ title, said, children }: { title: string; said: Said; children: ReactNode }) {
  const copy = panelCopy();
  const heading = useRef<HTMLHeadingElement>(null);
  // Whoever cannot see that the screen changed is told by where they are on it, as it changes.
  useLayoutEffect(() => heading.current?.focus(), []);
  return (
    <section>
      <h1 ref={heading} tabIndex={-1}>
        {title}
      </h1>
      {said && "ok" in said ? <p role="status">{copy[said.ok]}</p> : null}
      {said && "why" in said ? (
        <p role="alert" className="door-refused">
          {fillCopy(copy[said.why]!, { detail: said.detail ?? "" })}
        </p>
      ) : null}
      {children}
    </section>
  );
}

function Passkey({ children }: { children: ReactNode }) {
  return browserSupportsWebAuthn() ? children : <p role="alert">{panelCopy()["door.unsupported"]}</p>;
}

function Setup({ at, said, busy, onCode }: { at: SetupAt; said: Said; busy: boolean; onCode: (at: SetupAt, code: string) => void }) {
  const copy = panelCopy();
  const [code, setCode] = useState("");
  const submit = (event: FormEvent) => {
    event.preventDefault();
    onCode(at, code);
  };
  return (
    <Screen title={copy["door.setup.title"]!} said={said}>
      {at === "none-left" ? <p>{copy["door.setup.noneLeft"]}</p> : null}
      <p>{copy["door.setup.how"]}</p>
      <ol>
        <li>
          {copy["door.setup.where"]}
          <details className="more">
            <summary className="focusable">{copy["door.setup.service"]}</summary>
            {/* The state directory is this machine's business and is not told to a page nobody signed in to. */}
            <p>{copy["door.setup.command"]}</p>
          </details>
        </li>
        <li>
          <Passkey>
            <form onSubmit={submit}>
              <label>
                {copy["door.setup.code"]}
                <input
                  className="focusable"
                  value={code}
                  onChange={(event) => setCode(event.target.value)}
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  maxLength={16}
                  required
                />
              </label>
              <button type="submit" className="focusable door-go" disabled={busy}>
                {copy[busy ? "door.waiting" : "door.setup.enroll"]}
              </button>
            </form>
          </Passkey>
        </li>
      </ol>
    </Screen>
  );
}

/** At the end of the panel's top bar: the way out, and a word before the session ends by itself. */
export function SessionBar({ session }: { session: DoorSession }) {
  const copy = panelCopy();
  const limits = useSyncExternalStore(session.subscribe, session.limits);
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    const id = setInterval(() => setNowMs(Date.now()), 1_000);
    return () => clearInterval(id);
  }, []);
  const left = Math.min(limits.idleAtMs, limits.endsAtMs) - nowMs;
  // Nothing done here moves the outer end, so no button offers to.
  const last = limits.endsAtMs - nowMs <= WARN_MS;
  const seconds = Math.max(0, Math.ceil(left / 1000));
  const time = `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, "0")}`;
  return (
    <div className="session-bar" data-testid="session-bar">
      {left <= WARN_MS ? (
        <>
          <p role="timer">{fillCopy(copy[last ? "door.ends.last" : "door.ends"], { time })}</p>
          {last ? null : (
            <button
              type="button"
              className="focusable"
              onClick={() => {
                setFailed(false);
                session.keep().catch(() => setFailed(true));
              }}
            >
              {copy["door.keep"]}
            </button>
          )}
          {failed ? <p role="alert">{copy["door.keep.failed"]}</p> : null}
        </>
      ) : null}
      <button type="button" className="focusable" onClick={() => session.signOut()}>
        {copy["door.signout"]}
      </button>
    </div>
  );
}
