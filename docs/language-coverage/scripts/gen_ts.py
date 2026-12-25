# -*- coding: utf-8 -*-
"""The TypeScript / JavaScript / ArkTS case corpus.

The same sources serve the three languages: they are written without type
annotations, so a .ts, a .js and a .ets file carry the same shapes.

usage: gen_ts.py
"""
import io
import os
import shutil
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import paths  # noqa: E402
from corpus import manifest_for, write_manifest  # noqa: E402

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

ROOT = paths.CASES

CASES = {
    "c01": [("c01_param_to_sink", """import { exec } from "child_process";

export function run(request: any): void {
  const value = request.cmd;
  exec(value);
}
""")],
    "c02": [("c02_return_to_sink", """import { exec } from "child_process";

function read(): string {
  return process.env.CMD ?? "";
}

export function run(): void {
  const cmd = read();
  exec(cmd);
}
""")],
    "c03": [("c03_field_to_sink", """import { exec } from "child_process";

export class Box {
  cmd: string = "";

  setCmd(value: string): void {
    this.cmd = value;
  }

  run(): void {
    exec(this.cmd);
  }
}
""")],
    "c04": [("c04_list_to_sink", """import { exec } from "child_process";

export function run(items: string[]): void {
  const first = items[0];
  exec(first);
}
""")],
    "c05": [("c05_map_to_sink", """import { exec } from "child_process";

export function run(table: Record<string, string>): void {
  const value = table["k"];
  exec(value);
}
""")],
    "c06": [("c06_virtual_to_sink", """import { exec } from "child_process";

export interface Runner {
  run(cmd: string): void;
}

export class Shell implements Runner {
  run(cmd: string): void {
    exec(cmd);
  }
}

export function go(runner: Runner, cmd: string): void {
  runner.run(cmd);
}
""")],
    "c07": [("c07_sink_file", """import { exec } from "child_process";
import { read } from "./c07_helper_file";

export function run(): void {
  const cmd = read();
  exec(cmd);
}
"""), ("c07_helper_file", """export function read(): string {
  return process.env.CMD ?? "";
}
""")],
    "c08": [("c08_sink_file", """import { exec } from "child_process";
import { Holder } from "./c08_holder";

export function run(holder: Holder): void {
  exec(holder.cmd);
}
"""), ("c08_holder", """export class Holder {
  cmd: string = process.env.CMD ?? "";
}
""")],
    "c09": [("c09_two_instances", """import { exec } from "child_process";

export class Box {
  cmd: string = "";
}

export function run(): void {
  const tainted = new Box();
  const clean = new Box();
  tainted.cmd = process.env.CMD ?? "";
  clean.cmd = "ls";
  exec(clean.cmd);
}
""")],
    "c10": [("c10_polymorphic", """import { exec } from "child_process";

export class Base {
  handle(value: string): void {
    // ignored
  }
}

export class Child extends Base {
  handle(value: string): void {
    exec(value);
  }
}

export function run(target: Base, cmd: string): void {
  target.handle(cmd);
}
""")],
    "c11": [("c11_branch_join", """import { exec } from "child_process";

export function run(flag: boolean): void {
  let cmd: string;
  if (flag) {
    cmd = process.env.CMD ?? "";
  } else {
    cmd = "ls";
  }
  exec(cmd);
}
""")],
    "c12": [("c12_reassigned_clean", """import { exec } from "child_process";

export function run(): void {
  let cmd = process.env.CMD ?? "";
  cmd = "ls";
  exec(cmd);
}
""")],
    "c13": [("c13_loop_carried", """import { exec } from "child_process";

export function run(): void {
  let cmd = "ls";
  for (let i = 0; i < 3; i++) {
    cmd = process.env.CMD ?? "";
  }
  exec(cmd);
}
""")],
    "c14": [("c14_try_catch", """import { exec } from "child_process";

export function run(): void {
  const cmd = process.env.CMD ?? "";
  try {
    exec(cmd);
  } catch (e) {
    exec(cmd);
  }
}
""")],
    "c15": [("c15_sql_sink", """export function run(statement: any, name: string): void {
  statement.executeQuery("SELECT * FROM users WHERE name = '" + name + "'");
}
""")],
    "c16": [("c16_response_write", """export function run(response: any, name: string): void {
  response.send("<p>" + name + "</p>");
}
""")],
    "c17": [("c17_oob_tainted_index", """export function run(data: number[], length: number): void {
  const value = data[length];
  console.log(value);
}
""")],
    "c18": [("c18_oob_constant", """export function run(): void {
  const data = [1, 2, 3];
  const value = data[5];
  console.log(value);
}
""")],
    "c19": [("c19_null_deref", """function maybe(): string | null {
  return null;
}

export function run(): void {
  const value = maybe();
  console.log(value.length);
}
""")],
    "c20": [("c20_null_checked", """function maybe(): string | null {
  return null;
}

export function run(): void {
  const value = maybe();
  if (value === null) {
    return;
  }
  console.log(value.length);
}
""")],
    "c21": [("c21_function_value", """import { exec } from "child_process";

export function run(request: any): void {
  const items = [request.cmd];
  items.forEach((item) => {
    exec(item);
  });
}
""")],
    "c22": [("c22_two_hops", """import { exec } from "child_process";

function first(value: string): string {
  return value;
}

function second(value: string): string {
  return first(value);
}

export function run(cmd: string): void {
  exec(second(cmd));
}
""")],
    "c23": [("c23_control_literal", """import { exec } from "child_process";

export function run(): void {
  exec("ls -la");
}
""")],
    "c24": [("c24_control_non_sink", """export function run(cmd: string): string {
  const copy = cmd.toUpperCase();
  return copy;
}
""")],
    "c25": [("c25_captured_write", """import { exec } from "child_process";

export class Runner {
  cmd = "ls";

  run(request: any): void {
    const action = () => {
      this.cmd = request.cmd;
    };
    action();
    exec(this.cmd);
  }
}
""")],
    "c26": [("c26_local_container", """import { exec } from "child_process";

export function run(): void {
  const items: string[] = [];
  items.push(process.env.CMD ?? "");
  exec(items[0]);
}
""")],
    "c27": [("c27_accessor", """import { exec } from "child_process";

export class Box {
  cmd: string = "";

  setCmd(value: string): void {
    this.cmd = value;
  }

  getCmd(): string {
    return this.cmd;
  }
}

export function run(): void {
  const holder = new Box();
  holder.setCmd(process.env.CMD ?? "");
  exec(holder.getCmd());
}
""")],
    "c28": [("c28_global", """import { exec } from "child_process";

let cmd = "";

function store(): void {
  cmd = process.env.CMD ?? "";
}

export function run(): void {
  store();
  exec(cmd);
}
""")],
    "c29": [("c29_concatenated", """import { exec } from "child_process";

export function run(): void {
  exec("ls " + (process.env.CMD ?? ""));
}
""")],
    "c30": [("c30_nested_field", """import { exec } from "child_process";

export class Inner {
  cmd: string = "";
}

export class Outer {
  inner: Inner = new Inner();
}

export function run(): void {
  const outer = new Outer();
  outer.inner.cmd = process.env.CMD ?? "";
  exec(outer.inner.cmd);
}
""")],
    "c33": [("c33_log_sink", """export function run(message: string): void {
  console.log(message);
}
""")],
    "c34": [("c34_format_string", """import { format } from "util";

export function run(template: string): void {
  format(template);
}
""")],
    "c35": [("c35_regex_sink", """export function run(pattern: string): void {
  new RegExp(pattern);
}
""")],
    "c36": [("c36_path_sink", """import * as fs from "fs";

export function run(path: string): void {
  fs.readFileSync(path);
}
""")],
    "c37": [("c37_console_sink", """export function run(message: string): void {
  console.log(message);
}
""")],
    "c38": [("c38_regex_capture", """import { exec } from "child_process";

export function run(body: string): void {
  const m = /name=([^&]+)/.exec(body);
  if (m) {
    exec(m[1]);
  }
}
""")],
    "c39": [("c39_alias_sink", """import { promises as fsp } from "fs";

export function run(path: string): void {
  fsp.readFile(path);
}
""")],
    "c40": [("c40_returned_closure", """import { exec } from "child_process";

export function make_handler(): (cmd: string) => void {
  return (cmd: string) => {
    exec(cmd);
  };
}
""")],
    "c41": [("c41_formatted", """import { exec } from "child_process";

export function run(): void {
  exec(`ls ${process.env.CMD ?? ""}`);
}
""")],
}

EXTENSIONS = {"ts": ".ts", "js": ".js", "arkts": ".ets"}


def main():
    for language, extension in EXTENSIONS.items():
        directory = os.path.join(ROOT, language)
        if os.path.isdir(directory):
            shutil.rmtree(directory)
        os.makedirs(directory)
        count = 0
        for case_id in sorted(CASES):
            for name, source in CASES[case_id]:
                path = os.path.join(directory, name + extension)
                with io.open(path, "w", encoding="utf-8", newline="\n") as handle:
                    handle.write(source)
                count += 1
        print("%-8s %d cases, %d files" % (language, len(CASES), count))
        # c31 asks for a CONSTRUCTION that the catalogue names as a
        # command sink.  This language's catalogue names none, so the
        # case does not apply here: the shape is the language's, and the
        # entry for it is missing.
        write_manifest(directory, manifest_for(sql=True, xss=True,
                                   extra={"c31": None}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
