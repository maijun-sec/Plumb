# -*- coding: utf-8 -*-
"""The Java case corpus: 30 cases, the reference implementation of the catalogue.

usage: gen_java.py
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

ROOT = os.path.join(paths.CASES, "java")

# The JDK's own `Runnable.run` is not a method of the case: renaming that
# call would change what the program calls, and the file would not compile.
JAVA_KEEP = {"c25": ["action.run("]}

CASES = {
    "c01": [("C01ParamToSink.java", """package cases;

public class C01ParamToSink {
    public static void run(String cmd) throws Exception {
        Runtime.getRuntime().exec(cmd);
    }
}
""")],
    "c02": [("C02ReturnToSink.java", """package cases;

public class C02ReturnToSink {
    static String read() {
        return System.getenv("CMD");
    }

    public static void run() throws Exception {
        String cmd = read();
        Runtime.getRuntime().exec(cmd);
    }
}
""")],
    "c03": [("C03FieldToSink.java", """package cases;

public class C03FieldToSink {
    private String cmd;

    public void setCmd(String value) {
        this.cmd = value;
    }

    public void run() throws Exception {
        Runtime.getRuntime().exec(this.cmd);
    }
}
""")],
    "c04": [("C04ListToSink.java", """package cases;

import java.util.List;

public class C04ListToSink {
    public static void run(List<String> items) throws Exception {
        String first = items.get(0);
        Runtime.getRuntime().exec(first);
    }
}
""")],
    "c05": [("C05MapToSink.java", """package cases;

import java.util.Map;

public class C05MapToSink {
    public static void run(Map<String, String> table) throws Exception {
        String value = table.get("k");
        Runtime.getRuntime().exec(value);
    }
}
""")],
    "c06": [("C06VirtualToSink.java", """package cases;

public class C06VirtualToSink {
    interface Runner {
        void run(String cmd) throws Exception;
    }

    static class Shell implements Runner {
        public void run(String cmd) throws Exception {
            Runtime.getRuntime().exec(cmd);
        }
    }

    public static void go(Runner runner, String cmd) throws Exception {
        runner.run(cmd);
    }
}
""")],
    "c07": [("C07SinkFile.java", """package cases;

public class C07SinkFile {
    public static void run() throws Exception {
        String cmd = C07HelperFile.read();
        Runtime.getRuntime().exec(cmd);
    }
}
"""), ("C07HelperFile.java", """package cases;

public class C07HelperFile {
    public static String read() {
        return System.getenv("CMD");
    }
}
""")],
    "c08": [("C08SinkFile.java", """package cases;

public class C08SinkFile {
    public static void run(C08Holder holder) throws Exception {
        Runtime.getRuntime().exec(holder.cmd);
    }
}
"""), ("C08Holder.java", """package cases;

public class C08Holder {
    public String cmd = System.getenv("CMD");
}
""")],
    "c09": [("C09TwoInstances.java", """package cases;

public class C09TwoInstances {
    static class Box {
        String cmd;
    }

    public static void run() throws Exception {
        Box tainted = new Box();
        Box clean = new Box();
        tainted.cmd = System.getenv("CMD");
        clean.cmd = "ls";
        Runtime.getRuntime().exec(clean.cmd);
    }
}
""")],
    "c10": [("C10Polymorphic.java", """package cases;

public class C10Polymorphic {
    static class Base {
        void handle(String value) {
        }
    }

    static class Child extends Base {
        void handle(String value) {
            try {
                Runtime.getRuntime().exec(value);
            } catch (Exception e) {
                // ignored
            }
        }
    }

    public static void run(Base target, String cmd) {
        target.handle(cmd);
    }
}
""")],
    "c11": [("C11BranchJoin.java", """package cases;

public class C11BranchJoin {
    public static void run(boolean flag) throws Exception {
        String cmd;
        if (flag) {
            cmd = System.getenv("CMD");
        } else {
            cmd = "ls";
        }
        Runtime.getRuntime().exec(cmd);
    }
}
""")],
    "c12": [("C12ReassignedClean.java", """package cases;

public class C12ReassignedClean {
    public static void run() throws Exception {
        String cmd = System.getenv("CMD");
        cmd = "ls";
        Runtime.getRuntime().exec(cmd);
    }
}
""")],
    "c13": [("C13LoopCarried.java", """package cases;

public class C13LoopCarried {
    public static void run() throws Exception {
        String cmd = "ls";
        for (int i = 0; i < 3; i++) {
            cmd = System.getenv("CMD");
        }
        Runtime.getRuntime().exec(cmd);
    }
}
""")],
    "c14": [("C14TryCatch.java", """package cases;

public class C14TryCatch {
    public static void run() throws Exception {
        String cmd = System.getenv("CMD");
        try {
            Runtime.getRuntime().exec(cmd);
        } catch (Exception e) {
            Runtime.getRuntime().exec(cmd);
        }
    }
}
""")],
    "c15": [("C15SqlSink.java", """package cases;

import java.sql.Statement;

public class C15SqlSink {
    public static void run(Statement statement, String name) throws Exception {
        statement.executeQuery("SELECT * FROM users WHERE name = '" + name + "'");
    }
}
""")],
    "c16": [("C16ResponseWrite.java", """package cases;

import java.io.PrintWriter;

public class C16ResponseWrite {
    public static void run(PrintWriter out, String name) {
        out.println("<p>" + name + "</p>");
    }
}
""")],
    "c17": [("C17OobTaintedIndex.java", """package cases;

public class C17OobTaintedIndex {
    public static void run(int[] data, int length) {
        int value = data[length];
        System.out.println(value);
    }
}
""")],
    "c18": [("C18OobConstant.java", """package cases;

public class C18OobConstant {
    public static void run() {
        int[] data = new int[10];
        int value = data[10];
        System.out.println(value);
    }
}
""")],
    "c19": [("C19NullDeref.java", """package cases;

public class C19NullDeref {
    static String maybe() {
        return null;
    }

    public static void run() {
        String value = maybe();
        int length = value.length();
        System.out.println(length);
    }
}
""")],
    "c20": [("C20NullChecked.java", """package cases;

public class C20NullChecked {
    static String maybe() {
        return null;
    }

    public static void run() {
        String value = maybe();
        if (value == null) {
            return;
        }
        int length = value.length();
        System.out.println(length);
    }
}
""")],
    "c21": [("C21FunctionValue.java", """package cases;

import java.util.function.Consumer;

public class C21FunctionValue {
    public static void run(String cmd) {
        Consumer<String> action = value -> {
            try {
                Runtime.getRuntime().exec(value);
            } catch (Exception e) {
                // ignored
            }
        };
        action.accept(cmd);
    }
}
""")],
    "c22": [("C22TwoHops.java", """package cases;

public class C22TwoHops {
    static String first(String value) {
        return value;
    }

    static String second(String value) {
        return first(value);
    }

    public static void run(String cmd) throws Exception {
        Runtime.getRuntime().exec(second(cmd));
    }
}
""")],
    "c23": [("C23ControlLiteral.java", """package cases;

public class C23ControlLiteral {
    public static void run() throws Exception {
        Runtime.getRuntime().exec("ls -la");
    }
}
""")],
    "c24": [("C24ControlNonSink.java", """package cases;

public class C24ControlNonSink {
    public static String run(String cmd) {
        String copy = cmd.toUpperCase();
        return copy;
    }
}
""")],
    "c25": [("C25CapturedWrite.java", """package cases;

public class C25CapturedWrite {
    private String cmd;

    public void run() throws Exception {
        Runnable action = () -> {
            this.cmd = System.getenv("CMD");
        };
        action.run();
        Runtime.getRuntime().exec(this.cmd);
    }
}
""")],
    "c26": [("C26LocalContainer.java", """package cases;

import java.util.ArrayList;
import java.util.List;

public class C26LocalContainer {
    public static void run() throws Exception {
        List<String> items = new ArrayList<>();
        items.add(System.getenv("CMD"));
        Runtime.getRuntime().exec(items.get(0));
    }
}
""")],
    "c27": [("C27Accessor.java", """package cases;

public class C27Accessor {
    private String cmd;

    public void setCmd(String value) {
        this.cmd = value;
    }

    public String getCmd() {
        return this.cmd;
    }

    public static void run() throws Exception {
        C27Accessor holder = new C27Accessor();
        holder.setCmd(System.getenv("CMD"));
        Runtime.getRuntime().exec(holder.getCmd());
    }
}
""")],
    "c28": [("C28Global.java", """package cases;

public class C28Global {
    static String cmd;

    static void store() {
        cmd = System.getenv("CMD");
    }

    public static void run() throws Exception {
        store();
        Runtime.getRuntime().exec(cmd);
    }
}
""")],
    "c29": [("C29Concatenated.java", """package cases;

public class C29Concatenated {
    public static void run() throws Exception {
        Runtime.getRuntime().exec("ls " + System.getenv("CMD"));
    }
}
""")],
    "c31": [("C31ConstructorSink.java", """package cases;

public class C31ConstructorSink {
    public static void run(String cmd) throws Exception {
        new ProcessBuilder(cmd);
    }
}
""")],
    "c30": [("C30NestedField.java", """package cases;

public class C30NestedField {
    static class Inner {
        String cmd;
    }

    static class Outer {
        Inner inner = new Inner();
    }

    public static void run() throws Exception {
        Outer outer = new Outer();
        outer.inner.cmd = System.getenv("CMD");
        Runtime.getRuntime().exec(outer.inner.cmd);
    }
}
""")],
    "c33": [("C33LogSink.java", """package cases;

import java.util.logging.Level;
import java.util.logging.Logger;

public class C33LogSink {
    public static void run(String message) {
        Logger.getLogger("cases").log(Level.INFO, message);
    }
}
""")],
    "c34": [("C34FormatString.java", """package cases;

public class C34FormatString {
    public static void run(String format) {
        String.format(format);
    }
}
""")],
    "c35": [("C35RegexSink.java", """package cases;

import java.util.regex.Pattern;

public class C35RegexSink {
    public static void run(String pattern) {
        Pattern.compile(pattern);
    }
}
""")],
    "c36": [("C36PathSink.java", """package cases;

import java.io.File;

public class C36PathSink {
    public static void run(String path) {
        new File(path);
    }
}
""")],
    "c37": [("C37ConsoleSink.java", """package cases;

public class C37ConsoleSink {
    public static void run(String message) {
        System.out.println(message);
    }
}
""")],
    "c38": [("C38RegexCapture.java", """package cases;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class C38RegexCapture {
    public static void run(String body) throws Exception {
        Matcher m = Pattern.compile("name=([^&]+)").matcher(body);
        Runtime.getRuntime().exec(m.group(1));
    }
}
""")],
    "c40": [("C40ReturnedClosure.java", """package cases;

public class C40ReturnedClosure {
    public static java.util.function.Consumer<String> makeHandler() {
        return cmd -> Runtime.getRuntime().exec(cmd);
    }
}
""")],
    "c41": [("C41Formatted.java", """package cases;

public class C41Formatted {
    public static void run() throws Exception {
        Runtime.getRuntime().exec(String.format("ls %s", System.getenv("CMD")));
    }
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
            # Every case's own names carry the case id.  The Java front end
            # records a method's signature without its class, so two classes
            # that declare the same method name and parameters are one entry
            # in the engine's per-signature tables -- and one case's reading
            # then depends on which other case was registered last.
            source = naming.rename(source, case_id.upper(), naming.JAVA_IDS,
                                   JAVA_KEEP.get(case_id, []))
            path = os.path.join(ROOT, name)
            with io.open(path, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(source)
            count += 1
    print("%s: %d cases, %d files" % (ROOT, len(CASES), count))
    # c39 asks for a BINDING that names another name -- an import under
    # another name -- and this language has no syntax for one.  The shape
    # does not apply here, and the entry for it is missing.
    write_manifest(ROOT, manifest_for(sql=True, xss=True,
                               extra={"c39": None}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
