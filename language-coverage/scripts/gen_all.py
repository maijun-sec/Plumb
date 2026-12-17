# -*- coding: utf-8 -*-
"""Write the twenty-four cases of every language, then measure them.

usage:
    python scripts/gen_all.py
    python scripts/bench.py <jar> [language ...]
"""
import io
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import paths  # noqa: E402

sys.stdout.reconfigure(encoding="utf-8", errors="replace")


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    order = ["gen_java.py", "gen_ts.py", "gen_python.py", "gen_php.py",
             "gen_go.py", "gen_csharp.py", "gen_jvm2.py"]
    for name in order:
        script = os.path.join(here, name)
        namespace = {"__name__": "__main__", "__file__": script}
        with io.open(script, "r", encoding="utf-8") as handle:
            code = compile(handle.read(), script, "exec")
        try:
            exec(code, namespace)
        except SystemExit as exit_code:
            if exit_code.code:
                raise
    print("corpus: %s" % paths.CASES)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
