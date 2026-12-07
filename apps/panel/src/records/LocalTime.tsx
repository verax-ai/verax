import { readLang } from "../lang.ts";
import { localClock, localDate, localStamp, utcStamp } from "./time.ts";

/**
 * A time a person reads, with the exact UTC stamp on the element itself.
 * `breakable` offers a line break between the date and the clock so a narrow
 * column can wrap (the agents table). `clock` is the time of day alone, for
 * a strip whose marks share one UTC day.
 */
export function LocalTime({
  ms,
  breakable = false,
  clock = false,
}: {
  ms: number;
  breakable?: boolean;
  clock?: boolean;
}) {
  const lang = readLang();
  const utc = utcStamp(ms);
  if (!utc) return <>not measured</>;
  if (clock) {
    return (
      <time dateTime={utc} title={utc}>
        {localClock(ms, lang)}
      </time>
    );
  }
  if (breakable) {
    const date = localDate(ms, lang);
    const time = localClock(ms, lang);
    return (
      <time dateTime={utc} title={utc}>
        {date}
        {lang === "en" ? "," : ""}
        <wbr /> {time}
      </time>
    );
  }
  return (
    <time dateTime={utc} title={utc}>
      {localStamp(ms, lang)}
    </time>
  );
}
