// The sidecar's entry point: a request/response loop over stdio.
//
// The process reads one frame at a time, dispatches it, and writes one frame
// back. It exits when the pipe closes or when it is asked to shut down.
//
// EVERY FAILURE IS REPORTED, NEVER SWALLOWED. A sidecar that dies silently
// would leave the Java side believing the project had no findings. So an
// error becomes an `ok: false` response, and the process stays alive to
// answer the next request.
//
// The frames are length-prefixed JSON: a 4-byte big-endian length, then the
// UTF-8 payload. A source file may contain any byte in a string literal,
// including a newline, so a line-oriented protocol would have to escape or
// guess; a length prefix has no such ambiguity.

import { readFileSync } from "node:fs";
import { relative, resolve, sep } from "node:path";

import phpParser from "php-parser";

import { IR_VERSION, OP, PROBLEM, PROTOCOL_VERSION, stamp } from "./protocol.mjs";
import { DROP_IMPACT, Translator, preprocessSource } from "./translator.mjs";

const { parseCode } = phpParser;

/** The project the sidecar currently holds. */
let session = null;

/**
 * The parser's own settings.
 *
 * `withPositions` is the one that matters: without it the AST carries no
 * line and no column, and a finding without a position is a finding nobody
 * can go and look at.
 */
const PARSER_OPTIONS = {
  parser: {
    extractDoc: false,
    suppressErrors: false,
    version: "8.3",
  },
  ast: {
    withPositions: true,
  },
};

/**
 * The parser's settings when it is asked to RECOVER rather than to refuse.
 *
 * `suppressErrors` makes the parser skip the statements it cannot read and
 * carry on with the rest. The file it hands back is therefore PARTIAL: the
 * parts that are sound are there, and the parts that are not are named in
 * `errors`. A file that is half analysed is a file whose findings are a
 * known lower bound, which is worth far more than a file that is not
 * analysed at all.
 */
const RECOVERY_OPTIONS = {
  parser: {
    extractDoc: false,
    suppressErrors: true,
    version: "8.3",
  },
  ast: {
    withPositions: true,
  },
};

/** The basename of a path, with the platform's separator handled. */
function basename(path) {
  const parts = path.split(/[\\/]/);
  return parts[parts.length - 1];
}

/** A path without its extension. */
function stripExtension(path) {
  const dot = path.lastIndexOf(".");
  return dot <= 0 ? path : path.slice(0, dot);
}

/**
 * The module a file belongs to: its path under the source root, with the
 * platform's separator turned into PHP's.
 */
function moduleNameOf(path, sourceRoot) {
  const absolute = resolve(path);
  if (!sourceRoot) {
    return stripExtension(basename(absolute)).split(sep).join("\\");
  }
  const rel = relative(resolve(sourceRoot), absolute);
  return stripExtension(rel.split(sep).join("/")).split("/").join("\\");
}

/**
 * The scope that DECLARES a file's top-level functions: the file itself.
 *
 * A top-level function's signature does not name the file that holds it, so
 * two files that each declare a function of the same name are ONE entry in
 * every table keyed by the signature alone -- and the file that lost is never
 * analysed, so its findings are gone without a word. The scope is what tells
 * them apart.
 *
 * The name keeps the extension, because the scope names a FILE: `helper.php`
 * and `helper.inc` are two files, and a scope that dropped the extension
 * would make them one again.
 */
function scopeNameOf(path, sourceRoot) {
  const absolute = resolve(path);
  if (!sourceRoot) {
    return basename(absolute);
  }
  const rel = relative(resolve(sourceRoot), absolute);
  return rel.split(sep).join("\\");
}

/** Handle one request. */
function handle(request) {
  if (!request || typeof request !== "object") {
    return failure(OP.PING, "the request was not a JSON object");
  }
  const op = request.op;
  if (request.protocolVersion !== PROTOCOL_VERSION) {
    return failure(
      op ?? OP.PING,
      `this sidecar speaks protocol version ${PROTOCOL_VERSION}, and the request said ` +
        `${request.protocolVersion === undefined ? "nothing" : request.protocolVersion}`,
    );
  }
  if (request.irVersion !== undefined && request.irVersion !== IR_VERSION) {
    return failure(
      op ?? OP.PING,
      `this sidecar was built against IR version ${IR_VERSION}, and the request said ` +
        `${request.irVersion}`,
    );
  }
  switch (op) {
    case OP.PING:
      return { ...stamp(), op, ok: true };
    case OP.SHUTDOWN:
      return null;
    case OP.OPEN_PROJECT:
      return openProject(request);
    case OP.TRANSLATE:
      return translate(request);
    case OP.CLOSE_PROJECT:
      session = null;
      return { ...stamp(), op, ok: true };
    default:
      return failure(op, `unknown operation: ${String(op)}`);
  }
}

/** Open the project: remember where its files live. */
function openProject(request) {
  const sources = Array.isArray(request.sources) ? request.sources : [];
  const paths = sources
    .map((s) => (typeof s === "string" ? s : s && s.path))
    .filter((p) => typeof p === "string" && p.length > 0);
  if (paths.length === 0) {
    return failure(OP.OPEN_PROJECT, "the project has no source files");
  }
  session = { sourceRoot: request.sourceRoot ?? null, files: paths };
  return { ...stamp(), op: OP.OPEN_PROJECT, ok: true, projectId: request.projectId };
}

/** Translate one file of the open project. */
function translate(request) {
  const path = request.path;
  if (typeof path !== "string" || path.length === 0) {
    return failure(OP.TRANSLATE, "the request names no file");
  }
  let text;
  try {
    text = readFileSync(path, "utf8");
  } catch (e) {
    return failure(OP.TRANSLATE, `the file could not be read: ${describe(e)}`);
  }

  let program = null;
  const problems = [];
  const programDrops = [];

  // The preprocessor rewrites the few forms the parser cannot read
  // (`"$_GET['x']"`), and it reports the shift it applied so the positions
  // in the TAC still point at the original source.
  //
  // A REWRITE IS A LAST RESORT, NOT A GIVEN. A rewrite that does not parse
  // is worse than no rewrite at all, because a file that does not parse is a
  // file that is not analysed: every sink in it disappears from the scan. So
  // the rewritten source is tried first, the source as it was WRITTEN
  // second, and only then the parser's own recovery.
  const rewritten = preprocessSource(text);
  let source = rewritten.text;
  let shifts = rewritten.shifts;

  try {
    program = parseCode(source, PARSER_OPTIONS);
  } catch (e) {
    if (source !== text) {
      // The rewrite is what broke the file. Parse the file as it was written.
      try {
        program = parseCode(text, PARSER_OPTIONS);
        source = text;
        shifts = [];
      } catch (ignored) {
        program = null;
      }
    }
    if (program === null) {
      // NEITHER parses. The parser can still recover the parts that are
      // sound, and a file that is HALF analysed is a file whose findings are
      // a known lower bound -- which is worth far more than a file that is
      // not analysed at all. What was lost is reported, never swallowed.
      try {
        program = parseCode(text, RECOVERY_OPTIONS);
      } catch (fatal) {
        // A file that does not parse is a file that is not PHP. Saying so is
        // the difference between a known lower bound and a silent surprise.
        return failure(OP.TRANSLATE, `the file is not valid PHP: ${describe(fatal)}`);
      }
      const errors = program.errors ?? [];
      for (const error of errors) {
        problems.push({
          kind: PROBLEM.PARSE,
          message: `the file did not parse: ${error.message}`,
          nodeClass: "Program",
          line: error.loc?.start?.line ?? -1,
          column: error.loc?.start?.column ?? -1,
        });
      }
      programDrops.push({
        construct: "parse.recovered",
        detail:
          `the file did not parse, and ${errors.length} of its constructs were lost to the ` +
          "parse error",
        impact: DROP_IMPACT.SEMANTICS,
        line: errors[0]?.loc?.start?.line ?? -1,
        column: errors[0]?.loc?.start?.column ?? -1,
        scope: "PROGRAM",
      });
    }
  }

  const sourceRoot = session ? session.sourceRoot : null;
  const translator = new Translator({
    moduleName: moduleNameOf(path, sourceRoot),
    scopeName: scopeNameOf(path, sourceRoot),
    text,
    shifts,
  });
  let result;
  try {
    result = translator.translateProgram(program);
  } catch (e) {
    return failure(OP.TRANSLATE, `the file could not be translated: ${describe(e)}`);
  }
  return {
    ...stamp(),
    op: OP.TRANSLATE,
    ok: true,
    // The capabilities the sender declares. The engine reads the new channels
    // because the sidecar SAYS it has them, not because a key happens to be
    // there: "the key is absent" and "the value is empty" are the same thing
    // in JSON, and the two mean different things.
    capabilities: ["drops", "guards", "tryRegions", "annotations", "domains", "labels", "types"],
    problems,
    programDrops,
    types: result.types ?? [],
    functions: result.functions,
  };
}

/** A failure response. */
function failure(op, message) {
  return { ...stamp(), op, ok: false, error: message };
}

/** A message that says what went wrong, without the stack. */
function describe(e) {
  if (e instanceof Error) return e.message;
  return String(e);
}

// ---- the framing ---------------------------------------------------------------------------

/**
 * The bytes that have arrived but do not yet make a whole frame.
 *
 * A stream hands over whatever bytes happen to be available, so the framing
 * is done here rather than at the stream: a frame is complete when the buffer
 * holds its four-byte length AND that many payload bytes.
 */
let pending = Buffer.alloc(0);

/** Write one frame to stdout. */
function writeFrame(payload) {
  const bytes = Buffer.from(payload, "utf8");
  const header = Buffer.alloc(4);
  header.writeUInt32BE(bytes.length, 0);
  process.stdout.write(header);
  process.stdout.write(bytes);
}

/** Answer one request frame. */
function respond(payload) {
  let request;
  try {
    request = JSON.parse(payload);
  } catch (e) {
    return failure(OP.PING, `the request was not JSON: ${describe(e)}`);
  }
  try {
    return handle(request);
  } catch (e) {
    return failure(request && request.op, `the operation failed: ${describe(e)}`);
  }
}

/** Answer every whole frame in the buffer. */
function drain() {
  while (pending.length >= 4) {
    const length = pending.readUInt32BE(0);
    if (pending.length < 4 + length) return;
    const payload = pending.subarray(4, 4 + length).toString("utf8");
    pending = pending.subarray(4 + length);
    const response = respond(payload);
    if (response === null) {
      process.exit(0);
    }
    writeFrame(JSON.stringify(response));
  }
}

process.stdin.on("data", (chunk) => {
  pending = Buffer.concat([pending, chunk]);
  drain();
});

process.stdin.on("end", () => {
  process.exit(0);
});

process.stdin.on("error", (e) => {
  process.stderr.write(`plumb-php-sidecar: could not read from stdin: ${describe(e)}\n`);
  process.exit(1);
});

drain();
