const DATA = [...Buffer.from("data:")];
/**
 * What a reader of an event stream passes over where it begins: the mark of the byte order, then that mark written as three
 * characters. The library passes over the second only when it comes in one piece, so a stream with that one is taken as too wide:
 * nothing says what its first line is.
 */
const MARKS = [0xef, 0xbb, 0xbf, 0xc3, 0xaf, 0xc2, 0xbb, 0xc2, 0xbf];

/**
 * Whether a message that comes in pieces has more than `most` names at its top, or all the messages of a list together.
 * In an event stream the message is what the `data:` lines of one event hold.
 *
 * The library has a text for each name there that it does not know, and takes all the messages of a list in one go. Both
 * happen before anybody else sees the message, so this goes by the bytes: whatever stands in a string or deeper is passed over.
 */
export function topCounter(most: number, events: boolean): (piece: Uint8Array) => boolean {
  let depth = 0;
  let list = false;
  let commas = 0;
  let quoted = false;
  let escaped = false;
  // Of the line of an event stream: its first bytes that were read, and whether they are those of `data:`.
  let read = 0;
  let data = false;
  let afterCr = false;
  let begun = !events;
  let mark = 0;
  return (piece) => {
    for (let at = 0; at < piece.length; at += 1) {
      const byte = piece[at]!;
      if (!begun) {
        if (mark === 0 && byte !== MARKS[0]) mark = 3;
        if (byte === MARKS[mark]) {
          mark += 1;
          if (mark === MARKS.length) return true;
          continue;
        }
        begun = true;
        // A part of a mark belongs to the name of the first line, which is not `data` then.
        if (mark !== 3) read = DATA.length;
      }
      if (events) {
        if (byte === 0x0a && afterCr) {
          afterCr = false;
          continue;
        }
        afterCr = byte === 0x0d;
        if (byte === 0x0a || afterCr) {
          // An empty line ends the event.
          if (read === 0) {
            depth = commas = 0;
            quoted = escaped = false;
          }
          read = 0;
          continue;
        }
        if (read < DATA.length) {
          data = (read === 0 || data) && byte === DATA[read];
          read += 1;
          continue;
        }
        if (!data) continue;
      }
      if (quoted) {
        if (escaped) escaped = false;
        else if (byte === 0x5c) escaped = true;
        else if (byte === 0x22) quoted = false;
      } else if (byte === 0x22) quoted = true;
      else if (byte === 0x7b || byte === 0x5b) {
        if (depth === 0) list = byte === 0x5b;
        depth += 1;
      } else if (byte === 0x7d || byte === 0x5d) depth -= 1;
      else if (byte === 0x2c && (depth === 1 || (depth === 2 && list)) && (commas += 1) >= most) return true;
    }
    return false;
  };
}
