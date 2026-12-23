# -*- coding: utf-8 -*-
"""The PHP case corpus: 30 cases.

usage: gen_php.py
"""
import io
import os
import shutil
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import paths  # noqa: E402
from corpus import manifest_for, write_manifest  # noqa: E402
import naming  # noqa: E402

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

ROOT = os.path.join(paths.CASES, "php")

CASES = {
    "c01": [("c01_param_to_sink.php", """<?php
function run($cmd) {
    system($cmd);
}
""")],
    "c02": [("c02_return_to_sink.php", """<?php
function read() {
    return $_ENV["CMD"] ?? "";
}

function run() {
    $cmd = read();
    system($cmd);
}
""")],
    "c03": [("c03_field_to_sink.php", """<?php
class Box {
    public $cmd = "";

    public function setCmd($value) {
        $this->cmd = $value;
    }

    public function run() {
        system($this->cmd);
    }
}
""")],
    "c04": [("c04_list_to_sink.php", """<?php
function run($items) {
    $first = $items[0];
    system($first);
}
""")],
    "c05": [("c05_map_to_sink.php", """<?php
function run($table) {
    $value = $table["k"];
    system($value);
}
""")],
    "c06": [("c06_virtual_to_sink.php", """<?php
interface Runner {
    public function run($cmd);
}

class Shell implements Runner {
    public function run($cmd) {
        system($cmd);
    }
}

function go($runner, $cmd) {
    $runner->run($cmd);
}
""")],
    "c07": [("c07_sink_file.php", """<?php
require_once __DIR__ . "/c07_helper_file.php";

function run() {
    $cmd = readHelper();
    system($cmd);
}
"""), ("c07_helper_file.php", """<?php
function readHelper() {
    return $_ENV["CMD"] ?? "";
}
""")],
    "c08": [("c08_sink_file.php", """<?php
require_once __DIR__ . "/c08_holder.php";

function run($holder) {
    system($holder->cmd);
}
"""), ("c08_holder.php", """<?php
class Holder {
    public $cmd = "";
}
""")],
    "c09": [("c09_two_instances.php", """<?php
class Box {
    public $cmd = "";
}

function run() {
    $tainted = new Box();
    $clean = new Box();
    $tainted->cmd = $_ENV["CMD"] ?? "";
    $clean->cmd = "ls";
    system($clean->cmd);
}
""")],
    "c10": [("c10_polymorphic.php", """<?php
class Base {
    public function handle($value) {
    }
}

class Child extends Base {
    public function handle($value) {
        system($value);
    }
}

function run($target, $cmd) {
    $target->handle($cmd);
}
""")],
    "c11": [("c11_branch_join.php", """<?php
function run($flag) {
    if ($flag) {
        $cmd = $_ENV["CMD"] ?? "";
    } else {
        $cmd = "ls";
    }
    system($cmd);
}
""")],
    "c12": [("c12_reassigned_clean.php", """<?php
function run() {
    $cmd = $_ENV["CMD"] ?? "";
    $cmd = "ls";
    system($cmd);
}
""")],
    "c13": [("c13_loop_carried.php", """<?php
function run() {
    $cmd = "ls";
    for ($i = 0; $i < 3; $i++) {
        $cmd = $_ENV["CMD"] ?? "";
    }
    system($cmd);
}
""")],
    "c14": [("c14_try_catch.php", """<?php
function run() {
    $cmd = $_ENV["CMD"] ?? "";
    try {
        system($cmd);
    } catch (Throwable $e) {
        system($cmd);
    }
}
""")],
    "c15": [("c15_sql_sink.php", """<?php
function run($pdo, $name) {
    $statement = $pdo->prepare("SELECT * FROM users WHERE name = '" . $name . "'");
    $statement->execute();
}
""")],
    "c16": [("c16_response_write.php", """<?php
function run($name) {
    echo "<p>" . $name . "</p>";
}
""")],
    "c17": [("c17_oob_tainted_index.php", """<?php
function run($data, $length) {
    $value = $data[$length];
    echo $value;
}
""")],
    "c18": [("c18_oob_constant.php", """<?php
function run() {
    $data = [1, 2, 3];
    $value = $data[5];
    echo $value;
}
""")],
    "c19": [("c19_null_deref.php", """<?php
function run($json) {
    $value = json_decode($json, true);
    $item = $value["k"];
    echo $item;
}
""")],
    "c20": [("c20_null_checked.php", """<?php
function run($json) {
    $value = json_decode($json, true);
    if ($value === null) {
        return;
    }
    $item = $value["k"];
    echo $item;
}
""")],
    "c21": [("c21_function_value.php", """<?php
function run() {
    $items = [$_GET["cmd"]];
    array_map(function ($item) {
        system($item);
    }, $items);
}
""")],
    "c22": [("c22_two_hops.php", """<?php
function first($value) {
    return $value;
}

function second($value) {
    return first($value);
}

function run($cmd) {
    system(second($cmd));
}
""")],
    "c23": [("c23_control_literal.php", """<?php
function run() {
    system("ls -la");
}
""")],
    "c24": [("c24_control_non_sink.php", """<?php
function run($cmd) {
    $copy = strtoupper($cmd);
    return $copy;
}
""")],
    "c25": [("c25_captured_write.php", """<?php
class Runner {
    public $cmd = "ls";

    function run() {
        $action = function () {
            $this->cmd = $_ENV["CMD"] ?? "";
        };
        $action();
        system($this->cmd);
    }
}
""")],
    "c26": [("c26_local_container.php", """<?php
function run() {
    $items = [];
    $items[] = $_ENV["CMD"] ?? "";
    system($items[0]);
}
""")],
    "c27": [("c27_accessor.php", """<?php
class Box {
    public $cmd = "";

    public function setCmd($value) {
        $this->cmd = $value;
    }

    public function getCmd() {
        return $this->cmd;
    }
}

function run() {
    $holder = new Box();
    $holder->setCmd($_ENV["CMD"] ?? "");
    system($holder->getCmd());
}
""")],
    "c28": [("c28_global.php", """<?php
class Box {
    public static $cmd = "";

    public static function store() {
        self::$cmd = $_ENV["CMD"] ?? "";
    }

    public static function run() {
        self::store();
        system(self::$cmd);
    }
}
""")],
    "c29": [("c29_concatenated.php", """<?php
function run() {
    system("ls " . ($_ENV["CMD"] ?? ""));
}
""")],
    "c30": [("c30_nested_field.php", """<?php
class Inner {
    public $cmd = "";
}

class Outer {
    public $inner;

    public function __construct() {
        $this->inner = new Inner();
    }
}

function run() {
    $outer = new Outer();
    $outer->inner->cmd = $_ENV["CMD"] ?? "";
    system($outer->inner->cmd);
}
""")],
    "c33": [("c33_log_sink.php", """<?php
function run($message) {
    error_log($message);
}
""")],
    "c34": [("c34_format_string.php", """<?php
function run($format) {
    sprintf($format);
}
""")],
    "c35": [("c35_regex_sink.php", """<?php
function run($pattern) {
    preg_match($pattern, "x");
}
""")],
    "c36": [("c36_path_sink.php", """<?php
function run($path) {
    file_get_contents($path);
}
""")],
    "c37": [("c37_console_sink.php", """<?php
function run($message) {
    error_log($message);
}
""")],
    "c38": [("c38_regex_capture.php", """<?php
function run($body) {
    $parts = preg_split('/name=([^&]+)/', $body);
    exec($parts[0]);
}
""")],
    "c39": [("c39_alias_sink.php", """<?php
use function file_get_contents as read_file;

function run($path) {
    read_file($path);
}
""")],
    "c40": [("c40_returned_closure.php", """<?php
function make_handler() {
    return function ($cmd) {
        exec($cmd);
    };
}
""")],
    "c41": [("c41_formatted.php", """<?php
function run() {
    system(sprintf("ls %s", $_ENV["CMD"] ?? ""));
}
""")],
}


def main():
    if os.path.isdir(ROOT):
        shutil.rmtree(ROOT)
    os.makedirs(ROOT)
    count = 0
    for case_id in sorted(CASES):
        for name, source in CASES[case_id]:
            # Every case's top-level names carry the case id, so the thirty
            # cases can share one directory without overwriting each other.
            source = naming.rename(source, case_id.upper(), naming.PHP_IDS)
            with io.open(os.path.join(ROOT, name), "w", encoding="utf-8",
                         newline="\n") as handle:
                handle.write(source)
            count += 1
    print("%s: %d cases, %d files" % (ROOT, len(CASES), count))
    # c31 asks for a CONSTRUCTION that the catalogue names as a
    # command sink.  This language's catalogue names none, so the
    # case does not apply here: the shape is the language's, and the
    # entry for it is missing.
    write_manifest(ROOT, manifest_for(sql=True, xss=True,
                               extra={"c31": None}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
