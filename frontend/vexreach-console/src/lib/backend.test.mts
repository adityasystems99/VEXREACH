// Run with `npm test` (node --test; Node 24 runs TypeScript directly). No dependencies.
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { redactPaths } from "./backend.ts";

// String.raw keeps backslashes as they appear in the backend's text. Python's OSError text
// quotes the file name with repr(), so Windows paths there show doubled backslashes.
const R = String.raw;

describe("redactPaths", () => {
  const cases: [name: string, input: string, want: string][] = [
    // Behaviour kept from before.
    ["quoted POSIX path", "Target path does not exist: '/srv/data/app'", "Target path does not exist: '[path]'"],
    ["errno message", "[Errno 13] Permission denied: '/var/lib/vexreach/x.db'", "[Errno 13] Permission denied: '[path]'"],
    ["at-suffix", "boom at /opt/app/x.py line 3", "boom"],
    ["unquoted drive path", R`open C:\Users\svc\x.db failed`, "open [path] failed"],
    ["forward-slash drive path", "open C:/Users/svc/x.db failed", "open [path] failed"],
    // A POSIX name may hold ":", so the mask runs to the first space or quote.
    ["trivy cache path", "FATAL init error: /root/.cache/trivy/db/trivy.db: no such file", "FATAL init error: [path] no such file"],
    ["single-segment POSIX path", "GET /healthz returned 503", "GET /healthz returned 503"],
    ["prose slashes", "rate limit 120/min, TCP/IP and/or HTTP/1.1", "rate limit 120/min, TCP/IP and/or HTTP/1.1"],
    ["relative path", "missing 'src/app/x.ts'", "missing 'src/app/x.ts'"],
    ["drive letter in prose", "Use the C: drive", "Use the C: drive"],
    ["no path", "Readiness check failed: database unreachable", "Readiness check failed: database unreachable"],

    // Paths with spaces.
    ["quoted path with spaces", R`Binary 'C:\Program Files\Trivy\trivy.exe' not found on host PATH.`, "Binary '[path]' not found on host PATH."],
    ["quoted folder with a space", R`Binary 'C:\Program Files' not found on host PATH.`, "Binary '[path]' not found on host PATH."],
    ["repr path with spaces", R`[WinError 5] Access is denied: 'C:\\Users\\Jane Doe\\scans'`, "[WinError 5] Access is denied: '[path]'"],
    ["repr path with an apostrophe", R`[Errno 2] No such file or directory: "C:\\Users\\O'Brien\\x"`, `[Errno 2] No such file or directory: "[path]"`],
    ["quoted POSIX path with spaces", "Target path does not exist: '/home/Jane Doe/app'", "Target path does not exist: '[path]'"],
    ["unquoted path with spaces", R`C:\Users\Jane Doe\bin\trivy.exe not found on host PATH.`, "[path] not found on host PATH."],
    ["Program Files (x86)", R`run C:\Program Files (x86)\Trivy\trivy.exe failed`, "run [path] failed"],
    ["two drive paths", R`copy C:\a\b to D:\c\d`, "copy [path] to [path]"],
    ["path before a colon", R`C:\Users\Jane Doe\x.db: database is locked`, "[path]: database is locked"],

    // UNC paths.
    ["UNC path", R`cannot open \\fs01\share\scans\app`, "cannot open [path]"],
    ["UNC path with spaces", R`cannot open \\fs01\share\dir name\f.txt: locked`, "cannot open [path]: locked"],
    ["quoted UNC path", R`Target path does not exist: '\\fs01\share\app'`, "Target path does not exist: '[path]'"],
    ["UNC at-suffix", R`boom at \\fs01\share\x.py line 3`, "boom"],
    ["long UNC path", R`Target path is not a directory: \\?\UNC\fs01\Jane Doe\app`, "Target path is not a directory: [path]"],
    ["long drive path", R`Target path is not a directory: \\?\C:\Users\Jane Doe\app`, "Target path is not a directory: [path]"],
    ["device path", R`cannot open \\.\pipe\trivy: busy`, "cannot open [path]: busy"],
    ["a second drive ends the first path", R`copy C:\a to C:\Program Files\b`, "copy [path] to [path]"],
    // Known trade-off: a later backslash on the line extends the mask (it may be a folder with a space).
    ["later backslash on the line", R`open C:\x failed, regex \d+ invalid`, "open [path] invalid"],

    // The at-suffix goes from the last line only; earlier lines keep their text, paths masked.
    ["at-suffix on the last line", "Error: boom\n    at /app/a.js:1\n    at /app/b.js:2", "Error: boom\n    at [path]"],
    ["at-suffix on an earlier line", "open failed at /opt/app/x.db: permission denied\nretry later", "open failed at [path] permission denied\nretry later"],

    // Apostrophes: f-strings quote with '...' even when the path holds a '.
    ["apostrophe in a quoted Windows path", R`Binary 'C:\Users\O'Brien\tools\trivy.exe' not found on host PATH.`, "Binary '[path]' not found on host PATH."],
    ["apostrophe in a quoted POSIX path", "Target path does not exist: '/home/o'brien/notes.txt'", "Target path does not exist: '[path]'"],
    ["two apostrophes", R`open 'C:\Users\O'Brien's\x' failed`, "open '[path]' failed"],

    // Text after a path is kept.
    ["prose with slashes after a path", R`open C:\ProgramData\vexreach\x.db failed and/or is locked`, "open [path] failed and/or is locked"],
    ["TCP/IP after a path", R`copy C:\a\b over TCP/IP failed, see docs/troubleshooting.md`, "copy [path] over TCP/IP failed, see docs/troubleshooting.md"],
    ["diagnostic inside the quotes", R`err="/home/u/.cache/trivy/db/trivy.db: timeout" or "C:\ProgramData\trivy\db\trivy.db: timeout"`, `err="[path]: timeout" or "[path]: timeout"`],

    // Backslash escapes are not UNC paths.
    ["regex escape", R`String should match pattern '\\d+'`, R`String should match pattern '\\d+'`],
    ["escaped newline", R`unexpected token \\n in JSON at position 4`, R`unexpected token \\n in JSON at position 4`],

    // Single-segment quoted POSIX paths stay, like unquoted ones.
    ["quoted single segment", "GET '/healthz' and /x/y", "GET '/healthz' and [path]"],
  ];
  for (const [name, input, want] of cases) {
    it(name, () => assert.equal(redactPaths(input), want));
  }

  it("never leaves a part of a name with spaces", () => {
    const leaks = [
      R`C:\Users\Jane Doe\x`,
      R`'C:\Users\Jane Doe\x'`,
      R`"C:\\Users\\Jane Doe\\x"`,
      R`\\fs01\Jane Doe\x`,
      "'/home/Jane Doe/x'",
      R`C:\Users\Jane Doe\AppData\Local\trivy\db\trivy.db: open failed`,
    ]
      .map((m) => redactPaths(`error: ${m} (code 2)`))
      .filter((out) => /Jane|Doe/.test(out));
    assert.deepEqual(leaks, []);
  });

  it("is quick on long hostile input", () => {
    const hostile = [
      `'C:\\`.repeat(20_000),
      R`\\a `.repeat(20_000),
      " at /x".repeat(20_000),
      `${" at /x".repeat(20_000)}\nz`,
      `${" ".repeat(100_000)}x`,
      `at${" ".repeat(100_000)}x`,
      "'/a".repeat(20_000),
      `C:\\${"a ".repeat(50_000)}`,
      `/${"a".repeat(100_000)}`,
      `z\n${" at x".repeat(50_000)}`,
      `'[path]'a`.repeat(20_000),
      `"C:\\a: `.repeat(20_000),
      R`\\?\a `.repeat(20_000),
    ];
    const started = performance.now();
    for (const m of hostile) redactPaths(m);
    assert.ok(performance.now() - started < 1_000, "redactPaths took over a second");
  });
});
