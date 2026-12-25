# -*- coding: utf-8 -*-
"""The Python case corpus: 30 cases.

usage: gen_python.py
"""
import io
import os
import shutil
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import paths  # noqa: E402
from corpus import manifest_for, write_manifest  # noqa: E402

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

ROOT = os.path.join(paths.CASES, "python")

CASES = {
    "c01": [("c01_param_to_sink.py", """import subprocess


def run(cmd):
    subprocess.run(cmd, shell=True)
""")],
    "c02": [("c02_return_to_sink.py", """import os
import subprocess


def read():
    return os.environ.get("CMD", "")


def run():
    cmd = read()
    subprocess.run(cmd, shell=True)
""")],
    "c03": [("c03_field_to_sink.py", """import subprocess


class Box:
    def __init__(self):
        self.cmd = ""

    def set_cmd(self, value):
        self.cmd = value

    def run(self):
        subprocess.run(self.cmd, shell=True)
""")],
    "c04": [("c04_list_to_sink.py", """import subprocess


def run(items):
    first = items[0]
    subprocess.run(first, shell=True)
""")],
    "c05": [("c05_map_to_sink.py", """import subprocess


def run(table):
    value = table.get("k")
    subprocess.run(value, shell=True)
""")],
    "c06": [("c06_virtual_to_sink.py", """import subprocess


class Runner:
    def run(self, cmd):
        raise NotImplementedError


class Shell(Runner):
    def run(self, cmd):
        subprocess.run(cmd, shell=True)


def go(runner, cmd):
    runner.run(cmd)
""")],
    "c07": [("c07_sink_file.py", """import subprocess

from c07_helper_file import read


def run():
    cmd = read()
    subprocess.run(cmd, shell=True)
"""), ("c07_helper_file.py", """import os


def read():
    return os.environ.get("CMD", "")
""")],
    "c08": [("c08_sink_file.py", """import subprocess

from c08_holder import Holder


def run(holder):
    subprocess.run(holder.cmd, shell=True)
"""), ("c08_holder.py", """import os


class Holder:
    def __init__(self):
        self.cmd = os.environ.get("CMD", "")
""")],
    "c09": [("c09_two_instances.py", """import os
import subprocess


class Box:
    def __init__(self):
        self.cmd = ""


def run():
    tainted = Box()
    clean = Box()
    tainted.cmd = os.environ.get("CMD", "")
    clean.cmd = "ls"
    subprocess.run(clean.cmd, shell=True)
""")],
    "c10": [("c10_polymorphic.py", """import subprocess


class Base:
    def handle(self, value):
        raise NotImplementedError


class Child(Base):
    def handle(self, value):
        subprocess.run(value, shell=True)


def run(target, cmd):
    target.handle(cmd)
""")],
    "c11": [("c11_branch_join.py", """import os
import subprocess


def run(flag):
    if flag:
        cmd = os.environ.get("CMD", "")
    else:
        cmd = "ls"
    subprocess.run(cmd, shell=True)
""")],
    "c12": [("c12_reassigned_clean.py", """import os
import subprocess


def run():
    cmd = os.environ.get("CMD", "")
    cmd = "ls"
    subprocess.run(cmd, shell=True)
""")],
    "c13": [("c13_loop_carried.py", """import os
import subprocess


def run():
    cmd = "ls"
    for _ in range(3):
        cmd = os.environ.get("CMD", "")
    subprocess.run(cmd, shell=True)
""")],
    "c14": [("c14_try_catch.py", """import os
import subprocess


def run():
    cmd = os.environ.get("CMD", "")
    try:
        subprocess.run(cmd, shell=True)
    except OSError:
        subprocess.run(cmd, shell=True)
""")],
    "c15": [("c15_sql_sink.py", """def run(cursor, name):
    cursor.execute("SELECT * FROM users WHERE name = '" + name + "'")
""")],
    "c16": [("c16_response_write.py", """from django.http import HttpResponse


def run(name):
    return HttpResponse("<p>" + name + "</p>")
""")],
    "c17": [("c17_oob_tainted_index.py", """def run(data, length):
    value = data[length]
    print(value)
""")],
    "c18": [("c18_oob_constant.py", """def run():
    data = [1, 2, 3]
    value = data[5]
    print(value)
""")],
    "c19": [("c19_null_deref.py", """def maybe():
    return None


def run():
    value = maybe()
    print(value.length)
""")],
    "c20": [("c20_null_checked.py", """def maybe():
    return None


def run():
    value = maybe()
    if value is None:
        return
    print(value.length)
""")],
    "c21": [("c21_function_value.py", """import subprocess


def run(request):
    items = [request["cmd"]]
    list(map(lambda item: subprocess.run(item, shell=True), items))
""")],
    "c22": [("c22_two_hops.py", """import subprocess


def first(value):
    return value


def second(value):
    return first(value)


def run(cmd):
    subprocess.run(second(cmd), shell=True)
""")],
    "c23": [("c23_control_literal.py", """import subprocess


def run():
    subprocess.run("ls -la", shell=True)
""")],
    "c24": [("c24_control_non_sink.py", """def run(cmd):
    copy = cmd.upper()
    return copy
""")],
    "c25": [("c25_captured_write.py", """import os
import subprocess


class Runner:
    def __init__(self):
        self.cmd = "ls"

    def run(self):
        def action():
            self.cmd = os.environ.get("CMD", "")

        action()
        subprocess.run(self.cmd, shell=True)
""")],
    "c26": [("c26_local_container.py", """import os
import subprocess


def run():
    items = []
    items.append(os.environ.get("CMD", ""))
    subprocess.run(items[0], shell=True)
""")],
    "c27": [("c27_accessor.py", """import os
import subprocess


class Box:
    def __init__(self):
        self.cmd = ""

    def set_cmd(self, value):
        self.cmd = value

    def get_cmd(self):
        return self.cmd


def run():
    holder = Box()
    holder.set_cmd(os.environ.get("CMD", ""))
    subprocess.run(holder.get_cmd(), shell=True)
""")],
    "c28": [("c28_global.py", """import os
import subprocess

cmd = ""


def store():
    global cmd
    cmd = os.environ.get("CMD", "")


def run():
    store()
    subprocess.run(cmd, shell=True)
""")],
    "c29": [("c29_concatenated.py", """import os
import subprocess


def run():
    subprocess.run("ls " + os.environ.get("CMD", ""), shell=True)
""")],
    "c30": [("c30_nested_field.py", """import os
import subprocess


class Inner:
    def __init__(self):
        self.cmd = ""


class Outer:
    def __init__(self):
        self.inner = Inner()


def run():
    outer = Outer()
    outer.inner.cmd = os.environ.get("CMD", "")
    subprocess.run(outer.inner.cmd, shell=True)
""")],
    "c33": [("c33_log_sink.py", """import logging


def run(message):
    logging.info(message)
""")],
    "c34": [("c34_format_string.py", """def run(template):
    template.format(1)
""")],
    "c35": [("c35_regex_sink.py", """import re

def run(pattern):
    re.compile(pattern)
""")],
    "c36": [("c36_path_sink.py", """import shutil

def run(path):
    shutil.copyfile(path, "dst")
""")],
    "c37": [("c37_console_sink.py", """def run(message):
    print(message)
""")],
    "c38": [("c38_regex_capture.py", """import re
import subprocess


def run(body):
    m = re.search(r"name=([^&]+)", body)
    if m:
        subprocess.run(m.group(1), shell=True)
""")],
    "c39": [("c39_alias_sink.py", """from shutil import copyfile as cp


def run(path):
    cp(path, "dst")
""")],
    "c40": [("c40_returned_closure.py", """import subprocess


def make_handler():
    def inner(cmd):
        subprocess.run(cmd, shell=True)

    return inner
""")],
    "c41": [("c41_formatted.py", """import os
import subprocess


def run():
    subprocess.run("ls %s" % (os.environ.get("CMD", ""),), shell=True)
""")],
}


def main():
    if os.path.isdir(ROOT):
        shutil.rmtree(ROOT)
    os.makedirs(ROOT)
    count = 0
    for case_id in sorted(CASES):
        for name, source in CASES[case_id]:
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
