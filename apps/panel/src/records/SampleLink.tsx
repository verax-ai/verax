import type { Copy } from "../copy.ts";

/** The sample beside the screen and not on it: made-up rows never stand where real ones did. */
export function SampleLink({ copy, href }: { copy: Copy; href: string }) {
  return (
    <a className="refresh focusable" href={href} target="_blank" rel="noopener">
      {copy.showDemo}
    </a>
  );
}
