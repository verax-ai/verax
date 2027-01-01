import { strict as assert } from "node:assert";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

const pkgRoot = join(dirname(fileURLToPath(import.meta.url)), "..");
const repoRoot = join(pkgRoot, "..", "..");

const ALLOWED = new Set([
  // The body keeps files beside the ledger: it adds to them, mends them and waits for them the way the ledger does.
  "appendDurable",
  "appendLine",
  "isUnsettled",
  "laterWhenLetGo",
  "openOnlyName",
  "requireSettled",
  "settleTail",
  "laterSyncName",
  "makeDir",
  "makeDirs",
  "syncName",
  "writeSynced",
  "whenLetGo",
  "verifyLedger",
  "createProxy",
  // The downstream adapter validates the same dispatch descriptor as the proxy.
  "effectDescriptor",
  "sha256Canonical",
  // verax crypto reports the hash sha256Canonical applies; the name stays beside that function.
  "CANONICAL_HASH",
  // verax crypto reports the key type a third-party receipt is checked under; the gate stays beside the rejection.
  "thirdPartyAcceptsKeyType",
  "thirdPartyReceiptRejection",
  "samePublicKey",
  "LedgerDenyUnrecorded",
  // A tool of the body throws it when it waited and its call may not run any more.
  "MAX_NESTING",
  "MAX_TOOL_NAME_BYTES",
  "NotRun",
  "TOOL_NAME_TOO_LONG",
  "ARGUMENTS_TOO_DEEP",
  "CALL_UNRECORDABLE",
  "loadPolicy",
  // The spend gate refuses this class. The display class adds the characters
  // that draw nothing; approve-cli, the operator door and the pin command
  // escape it. Both live here so body does not grow a second copy.
  "TERMINAL_CONTROL_CLASS",
  "DISPLAY_ESCAPE_CLASS",
  // The printed form of text the process did not write: body's stderr lines
  // and the proxy's own both go through it.
  "terminalText",
  "terminalLines",
  "FileLedger",
  "MemoryLedger",
  "explain",
  "approvePending",
  "approvalArgsBound",
  "approvalDispatchArgs",
  "approvalsLogFor",
  // HTTP and CLI approve doors share the spend daily-max check; the factory
  // lives next to approvePending so both pass the same function.
  "createApprovalBudgetGuard",
  "enqueueApprovalCommand",
  "loadApprovalsFromDir",
  // The agents list, the ledger API and the operator door count a line left
  // out. The write path stays on loadApprovalsFromDir.
  "loadApprovalLinesFromDir",
  // Interactive approve and POST /api/approve stop on a repeated member in
  // the decision or inputs files the binding loaders read.
  "assertApprovalBindingLines",
  "loadEffectsFromDir",
  "parseChannelJsonl",
  "parseCardCsv",
  "reconcile",
  // reconcile-cli passes the decision-ref set; the loader lists the same
  // decision files verifyLedger reads, so it stays on this package's surface.
  "loadDecisionRefsFromDir",
  // The ledger API and card reconcile read the request hash on the decision
  // of a ref. The loader lists the same decision files.
  "loadDecisionRequestHashesFromDir",
  // The ledger API and card reconcile read the forwardedHash the signed
  // defer committed to, from the inputs row its inputsHash names.
  "loadSignedForwardedHashesFromDir",
  "tenantKey",
  "spokenReason",
  "checkpointsPath",
  "signEffectAttestation",
  "diskProbe",
  // The body's shutdown test holds an append open on the running server.
  // The ledger calls this same function.
  "ledgerOpen",
  // The body reads inputs.jsonl from its end for a ledger window; the reader
  // goes through the ledgerFs seam, so it has to be this package's.
  "readLedgerTail",
  "lockHolderAlive",
  // The body walks the ledger pieces (doctor, inputs window, witness) and
  // the manifest that names them is this package's file to read.
  "listPieceFiles",
  // Doctor compares the ref index to the pieces; the count lives next to
  // the manifest reader and must stay this package's.
  "indexCoverage",
  // verax anchor reads the checkpoints and writes the anchor rows that
  // verifyLedger checks; the file formats and the receipt reader stay here.
  "readCheckpointFile",
  "anchorEntryHash",
  "appendAnchor",
  "readAnchors",
  // verax crypto samples one receipt from the anchor file this name points at.
  "anchorsPath",
  // verax crypto reports the key type verifyLedger accepts; the gate stays beside the verifier.
  "ledgerVerifyAcceptsKeyType",
  // verax crypto reports the Signed Statement algorithm checkpointStatement writes.
  "ALG_EDDSA",
  // verax crypto reports the payload-hash algorithm checkpointStatement writes.
  "HASH_SHA256",
  // The SHA-512 route: verax anchor hashes, registers and checks with these, the
  // anchor service with the same ones, and verifyLedger reads the rows back.
  "anchorEntryHashSha512",
  "checkpointStatementSha512",
  "verifySha512ReceiptPair",
  "HASH_SHA512",
  // The service issues the pair under this label, and only where Node has ML-DSA-87.
  "VDS_RFC9162_SHA512",
  "mlDsa87Supported",
  // verax crypto reports what the pair needs and the hash its proof uses.
  "RECEIPT_SHA512_PAIR_ACCEPTANCE",
  "RECEIPT_SHA512_PROOF_HASH",
  // verax crypto reports the COSE algorithms verifyCoseSignature accepts, in check order.
  "RECEIPT_ACCEPTANCE",
  // verax crypto reports the hash the receipt inclusion proof uses.
  "RECEIPT_PROOF_HASH",
  "verifyReceipt",
  // The SCRAPI route: the witness signs the Signed Statement and the body
  // sends it, and verifyLedger reads both back, so the shape stays here.
  "isEntryId",
  "checkpointStatement",
  "readIssuerChain",
  "readCcfReceipt",
  "verifyCcfReceipt",
  // A service's refusal is concise problem details in CBOR; the body reads
  // the reason with the same bounded reader the receipts go through.
  "decodeCborItem",
  // verax crypto reads a stored receipt header. The payload may be detached.
  "decodeSign1",
  "lockState",
  "lockBeatOf",
  // The body files a removed passkey's mark and the proxy reads the marks
  // into the ledger: one name for the directory and one for the mark.
  "OPERATOR_REMOVED_DIR",
  "operatorRemovalMark",
  // The body halts, and the proxy refuses calls, through one in-process flag
  // for a halt whose switch file could not be written; both packages have
  // to read the same flag. Both make the switch and look at it in one way too.
  "clearProcessHalted",
  "isProcessHalted",
  "isProxyHalted",
  "makeHaltSwitch",
  "markProcessHalted",
  "nameHaltSwitch",
  "persistHaltedSwitch",
  "switchState",
  // The body creates, lists and plants canaries. The proxy compares them
  // before a tool runs and writes the halt switch. The value stays in the
  // state file; these names do not return it to a decision.
  "CANARY_CHECK_BOUND_MS",
  "CANARY_FILE",
  "CANARY_FINDING",
  "CANARY_SHAPES",
  "CanaryStoreError",
  "activeCanaryValue",
  "addCanary",
  "haltForCanary",
  "listCanaries",
  "loadActiveCanaries",
  "matchCanary",
  "readCanaryFile",
  "retireCanary",
  "writeCanaryFile",
  // Doctor names a downstream tool nobody labelled. The CLI clear appends
  // the line the body later signs. Both stay on this package so body does
  // not grow a second copy of the label table or the clear file.
  "unlabelledDownstreamNames",
  "appendTaintClearLine",
  // One reader for ledger lines: the body's reports and the proxy's leave out
  // a line with a repeated member name the same way and count it. The memory
  // store uses the same reader on a line and on one JSON file, and stops.
  "ledgerLineVerdict",
  "revokedIdOf",
  "readLedgerLines",
  "readLines",
  "repeatedMemberDocument",
  "repeatedMemberLine",
  "unreadLinesSegment",
  "readLedgerTailLines",
  // The memory commands hold the ledger lock, check every file the open
  // would read, and only then create keys and load.
  "assertLedgerOpen",
  "loadReconcileLedgerFromDir",
  "CheckedInputsLog",
  // The signing profile a ledger signs under: the body's read-only ledger
  // stub returns the classic one, and writers outside the proxy take the
  // policy hash and check a digest's width under a snapshot.
  "CLASSIC_PROFILE",
  "fitsProfile",
  "policyHashUnder",
  // verify and report read the ledger of a running body: both hold one cut of
  // its files, take their numbers inside it, and read the approval rows from
  // the same text the verifier read.
  "withLedgerCut",
  "readLedgerAtOneMoment",
  "approvalRowsOf",
  // The panel shows what a waiting call is bound to, and only from a hold the
  // ledger signed: the match is the one reconcile makes.
  "signedHoldsFromDir",
  // A count of decisions leaves out the record that an approval was used: it
  // decides about no call.
  "isTakeUp",
]);

describe("B1 exports map", () => {
  it("package.json exports only the root entry", () => {
    const pkg = JSON.parse(readFileSync(join(pkgRoot, "package.json"), "utf8")) as {
      exports: Record<string, string>;
    };
    assert.deepEqual(Object.keys(pkg.exports), ["."]);
  });

  it("index.ts value exports are the allowed set", () => {
    const src = readFileSync(join(pkgRoot, "src", "index.ts"), "utf8");
    const names = [...src.matchAll(/export\s+\{([^}]+)\}/g)]
      .flatMap((m) => m[1].split(","))
      .map((s) => s.trim().split(/\s+/)[0])
      .filter((s) => s && s !== "type");
    for (const name of names) {
      assert.ok(ALLOWED.has(name), `unexpected export ${name}`);
    }
    for (const name of ALLOWED) {
      assert.ok(names.includes(name), `missing export ${name}`);
    }
  });

  it("npm pack --dry-run lists the package and no test fixtures", () => {
    // --ignore-scripts: prepack would rebuild dist while other test files,
    // running at the same time, load it.
    // --json puts the file list on stdout whatever npm's log level is. The
    // notices carry it too, but under `npm run --silent` there are none, and
    // a check that reads them has nothing to read.
    const packed = spawnSync("npm", ["pack", "--dry-run", "--json", "--ignore-scripts", "-w", "@verax-ai/proxy"], {
      cwd: repoRoot,
      encoding: "utf8",
      shell: true,
    });
    assert.equal(packed.status, 0, `${packed.stdout ?? ""}\n${packed.stderr ?? ""}`);
    type Listing = { name: string; files: { path: string }[] };
    // npm 10 answers with a list, npm 12 with an object keyed by workspace.
    const parsed = JSON.parse(packed.stdout) as Listing[] | Record<string, Listing>;
    const listings = Array.isArray(parsed) ? parsed : Object.values(parsed);
    assert.deepEqual(listings.map((listing) => listing.name), ["@verax-ai/proxy"]);
    const paths = listings[0]!.files.map((file) => file.path);
    assert.ok(paths.includes("dist/index.js"), paths.join("\n"));
    assert.deepEqual(paths.filter((path) => path.includes("tests/")), []);
  });
});
