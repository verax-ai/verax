// Outside the suite glob. The test passes; the after hook never settles.
// A pending promise on its own does not hold the process, so the hook also
// leaves a timer. That timer is still armed when the hook times out.
import { after, it } from "node:test";

it("passes before the hook", () => {});

after(
  () =>
    new Promise(() => {
      setInterval(() => {}, 1_000);
    }),
);
