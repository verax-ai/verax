import { createRoot } from "react-dom/client";

import { Panel } from "../Panel.tsx";
import { DoorRoot } from "./DoorRoot.tsx";
import { sampleSession } from "./session.ts";
import "../blackbox/fonts.css";
import "../shared.css";
import "../style.css";
import "./door.css";

// The page of the @verax-ai/body package: scripts/build-panel.mjs puts this
// module in index.html where the development page has main.tsx.
const root = document.getElementById("root");
if (!root) throw new Error("missing-root");

const sample = new URLSearchParams(window.location.search).get("demo") === "1";
createRoot(root).render(sample ? <Panel session={sampleSession} /> : <DoorRoot />);
