/**
 * Which listener a pairing code or a passkey is for. The panel's carry
 * `for: "panel"`. One with no such field is the operator door's, as is every
 * one written before there was a panel. The relying party cannot tell the two
 * apart: a door may be at `localhost` too, at another time.
 *
 * Readers that name no audience get the unmarked ones alone, so a reader that
 * knows nothing of the panel does not take what was enrolled for it. A mark
 * this file does not know is nobody's.
 */
export type Audience = "panel";

export function isFor(row: { for?: unknown }, audience: Audience | undefined): boolean {
  return Object.hasOwn(row, "for") ? row.for === audience : audience === undefined;
}
