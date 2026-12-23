# -*- coding: utf-8 -*-
"""The C# case corpus: 30 cases.

usage: gen_csharp.py
"""
import io
import os
import shutil
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import paths  # noqa: E402
from corpus import LOG, PRIVACY, manifest_for, write_manifest  # noqa: E402
import naming  # noqa: E402

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

ROOT = os.path.join(paths.CASES, "csharp")

CASES = {
    "c01": [("C01ParamToSink.cs", """using System.Diagnostics;

namespace Cases
{
    public static class C01ParamToSink
    {
        public static void Run(string cmd)
        {
            Process.Start(cmd);
        }
    }
}
""")],
    "c02": [("C02ReturnToSink.cs", """using System;
using System.Diagnostics;

namespace Cases
{
    public static class C02ReturnToSink
    {
        static string Read()
        {
            return Environment.GetEnvironmentVariable("CMD") ?? "";
        }

        public static void Run()
        {
            string cmd = Read();
            Process.Start(cmd);
        }
    }
}
""")],
    "c03": [("C03FieldToSink.cs", """using System.Diagnostics;

namespace Cases
{
    public class C03FieldToSink
    {
        private string cmd = "";

        public void SetCmd(string value)
        {
            this.cmd = value;
        }

        public void Run()
        {
            Process.Start(this.cmd);
        }
    }
}
""")],
    "c04": [("C04ListToSink.cs", """using System.Collections.Generic;
using System.Diagnostics;

namespace Cases
{
    public static class C04ListToSink
    {
        public static void Run(List<string> items)
        {
            string first = items[0];
            Process.Start(first);
        }
    }
}
""")],
    "c05": [("C05MapToSink.cs", """using System.Collections.Generic;
using System.Diagnostics;

namespace Cases
{
    public static class C05MapToSink
    {
        public static void Run(Dictionary<string, string> table)
        {
            string value = table["k"];
            Process.Start(value);
        }
    }
}
""")],
    "c06": [("C06VirtualToSink.cs", """using System.Diagnostics;

namespace Cases
{
    public interface IRunner
    {
        void Run(string cmd);
    }

    public class Shell : IRunner
    {
        public void Run(string cmd)
        {
            Process.Start(cmd);
        }
    }

    public static class C06VirtualToSink
    {
        public static void Go(IRunner runner, string cmd)
        {
            runner.Run(cmd);
        }
    }
}
""")],
    "c07": [("C07SinkFile.cs", """using System.Diagnostics;

namespace Cases
{
    public static class C07SinkFile
    {
        public static void Run()
        {
            string cmd = C07HelperFile.Read();
            Process.Start(cmd);
        }
    }
}
"""), ("C07HelperFile.cs", """using System;

namespace Cases
{
    public static class C07HelperFile
    {
        public static string Read()
        {
            return Environment.GetEnvironmentVariable("CMD") ?? "";
        }
    }
}
""")],
    "c08": [("C08SinkFile.cs", """using System.Diagnostics;

namespace Cases
{
    public static class C08SinkFile
    {
        public static void Run(C08Holder holder)
        {
            Process.Start(holder.Cmd);
        }
    }
}
"""), ("C08Holder.cs", """using System;

namespace Cases
{
    public class C08Holder
    {
        public string Cmd = Environment.GetEnvironmentVariable("CMD") ?? "";

        // A type with no method at all yields NO function, and a file that
        // yields no function is recorded as "not analysed" rather than as
        // "clean".  The getter gives the file a function to analyse.
        public string Read()
        {
            return Cmd;
        }
    }
}
""")],
    "c09": [("C09TwoInstances.cs", """using System;
using System.Diagnostics;

namespace Cases
{
    public class Box
    {
        public string Cmd = "";
    }

    public static class C09TwoInstances
    {
        public static void Run()
        {
            Box tainted = new Box { Cmd = Environment.GetEnvironmentVariable("CMD") ?? "" };
            Box clean = new Box { Cmd = "ls" };
            Process.Start(clean.Cmd);
        }
    }
}
""")],
    "c10": [("C10Polymorphic.cs", """using System.Diagnostics;

namespace Cases
{
    public class Base
    {
        public virtual void Handle(string value)
        {
        }
    }

    public class Child : Base
    {
        public override void Handle(string value)
        {
            Process.Start(value);
        }
    }

    public static class C10Polymorphic
    {
        public static void Run(Base target, string cmd)
        {
            target.Handle(cmd);
        }
    }
}
""")],
    "c11": [("C11BranchJoin.cs", """using System;
using System.Diagnostics;

namespace Cases
{
    public static class C11BranchJoin
    {
        public static void Run(bool flag)
        {
            string cmd;
            if (flag)
            {
                cmd = Environment.GetEnvironmentVariable("CMD") ?? "";
            }
            else
            {
                cmd = "ls";
            }
            Process.Start(cmd);
        }
    }
}
""")],
    "c12": [("C12ReassignedClean.cs", """using System;
using System.Diagnostics;

namespace Cases
{
    public static class C12ReassignedClean
    {
        public static void Run()
        {
            string cmd = Environment.GetEnvironmentVariable("CMD") ?? "";
            cmd = "ls";
            Process.Start(cmd);
        }
    }
}
""")],
    "c13": [("C13LoopCarried.cs", """using System;
using System.Diagnostics;

namespace Cases
{
    public static class C13LoopCarried
    {
        public static void Run()
        {
            string cmd = "ls";
            for (int i = 0; i < 3; i++)
            {
                cmd = Environment.GetEnvironmentVariable("CMD") ?? "";
            }
            Process.Start(cmd);
        }
    }
}
""")],
    "c14": [("C14TryCatch.cs", """using System;
using System.Diagnostics;

namespace Cases
{
    public static class C14TryCatch
    {
        public static void Run()
        {
            string cmd = Environment.GetEnvironmentVariable("CMD") ?? "";
            try
            {
                Process.Start(cmd);
            }
            catch (Exception)
            {
                Process.Start(cmd);
            }
        }
    }
}
""")],
    "c15": [("C15SqlSink.cs", """using System.Data.SqlClient;

namespace Cases
{
    public static class C15SqlSink
    {
        public static void Run(SqlConnection connection, string name)
        {
            SqlCommand command = new SqlCommand("SELECT * FROM users WHERE name = '" + name + "'", connection);
            command.ExecuteNonQuery();
        }
    }
}
""")],
    "c16": [("C16ResponseWrite.cs", """using System.IO;

namespace Cases
{
    public static class C16ResponseWrite
    {
        public static void Run(TextWriter writer, string name)
        {
            writer.Write("<p>" + name + "</p>");
        }
    }
}
""")],
    "c17": [("C17OobTaintedIndex.cs", """namespace Cases
{
    public static class C17OobTaintedIndex
    {
        public static void Run(int[] data, int length)
        {
            int value = data[length];
            System.Console.WriteLine(value);
        }
    }
}
""")],
    "c18": [("C18OobConstant.cs", """namespace Cases
{
    public static class C18OobConstant
    {
        public static void Run()
        {
            int[] data = new int[] { 1, 2, 3 };
            int value = data[5];
            System.Console.WriteLine(value);
        }
    }
}
""")],
    "c19": [("C19NullDeref.cs", """namespace Cases
{
    public class Holder
    {
        public string Cmd = "";
    }

    public static class C19NullDeref
    {
        static Holder Maybe()
        {
            return null;
        }

        public static void Run()
        {
            Holder value = Maybe();
            string cmd = value.Cmd;
            System.Console.WriteLine(cmd);
        }
    }
}
""")],
    "c20": [("C20NullChecked.cs", """namespace Cases
{
    public class Holder
    {
        public string Cmd = "";
    }

    public static class C20NullChecked
    {
        static Holder Maybe()
        {
            return null;
        }

        public static void Run()
        {
            Holder value = Maybe();
            if (value == null)
            {
                return;
            }
            string cmd = value.Cmd;
            System.Console.WriteLine(cmd);
        }
    }
}
""")],
    "c21": [("C21FunctionValue.cs", """using System;
using System.Diagnostics;

namespace Cases
{
    public static class C21FunctionValue
    {
        public static void Run(string cmd)
        {
            Action<string> action = value => Process.Start(value);
            action(cmd);
        }
    }
}
""")],
    "c22": [("C22TwoHops.cs", """using System.Diagnostics;

namespace Cases
{
    public static class C22TwoHops
    {
        static string First(string value)
        {
            return value;
        }

        static string Second(string value)
        {
            return First(value);
        }

        public static void Run(string cmd)
        {
            Process.Start(Second(cmd));
        }
    }
}
""")],
    "c23": [("C23ControlLiteral.cs", """using System.Diagnostics;

namespace Cases
{
    public static class C23ControlLiteral
    {
        public static void Run()
        {
            Process.Start("ls -la");
        }
    }
}
""")],
    "c24": [("C24ControlNonSink.cs", """namespace Cases
{
    public static class C24ControlNonSink
    {
        public static string Run(string cmd)
        {
            return cmd.ToUpper();
        }
    }
}
""")],
    "c25": [("C25CapturedWrite.cs", """using System;
using System.Diagnostics;

namespace Cases
{
    public class C25CapturedWrite
    {
        private string cmd = "ls";

        public void Run()
        {
            Action action = () => { cmd = Environment.GetEnvironmentVariable("CMD"); };
            action();
            Process.Start(cmd);
        }
    }
}
""")],
    "c26": [("C26LocalContainer.cs", """using System;
using System.Collections.Generic;
using System.Diagnostics;

namespace Cases
{
    public static class C26LocalContainer
    {
        public static void Run()
        {
            List<string> items = new List<string>();
            items.Add(Environment.GetEnvironmentVariable("CMD"));
            Process.Start(items[0]);
        }
    }
}
""")],
    "c27": [("C27Accessor.cs", """using System;
using System.Diagnostics;

namespace Cases
{
    public class Box
    {
        private string cmd = "";

        public void SetCmd(string value)
        {
            this.cmd = value;
        }

        public string GetCmd()
        {
            return this.cmd;
        }
    }

    public static class C27Accessor
    {
        public static void Run()
        {
            Box holder = new Box();
            holder.SetCmd(Environment.GetEnvironmentVariable("CMD"));
            Process.Start(holder.GetCmd());
        }
    }
}
""")],
    "c28": [("C28Global.cs", """using System;
using System.Diagnostics;

namespace Cases
{
    public static class C28Global
    {
        private static string cmd = "";

        private static void Store()
        {
            cmd = Environment.GetEnvironmentVariable("CMD");
        }

        public static void Run()
        {
            Store();
            Process.Start(cmd);
        }
    }
}
""")],
    "c29": [("C29Concatenated.cs", """using System;
using System.Diagnostics;

namespace Cases
{
    public static class C29Concatenated
    {
        public static void Run()
        {
            Process.Start("ls " + Environment.GetEnvironmentVariable("CMD"));
        }
    }
}
""")],
    "c31": [("C31ConstructorSink.cs", """using System.Diagnostics;

namespace Cases
{
    public static class C31ConstructorSink
    {
        public static void Run(string cmd)
        {
            var info = new ProcessStartInfo(cmd);
        }
    }
}
""")],
    "c30": [("C30NestedField.cs", """using System;
using System.Diagnostics;

namespace Cases
{
    public class InnerPart
    {
        public string Cmd = "";
    }

    public class OuterPart
    {
        public InnerPart Part = new InnerPart();
    }

    public static class C30NestedField
    {
        public static void Run()
        {
            OuterPart outer = new OuterPart();
            outer.Part.Cmd = Environment.GetEnvironmentVariable("CMD");
            Process.Start(outer.Part.Cmd);
        }
    }
}
""")],
    "c33": [("C33LogSink.cs", """using System;

namespace Cases
{
    public static class C33LogSink
    {
        public static void Run(string message)
        {
            Console.WriteLine(message);
        }
    }
}
""")],
    "c34": [("C34FormatString.cs", """using System;

namespace Cases
{
    public static class C34FormatString
    {
        public static void Run(string format)
        {
            string.Format(format);
        }
    }
}
""")],
    "c35": [("C35RegexSink.cs", """using System;
using System.Text.RegularExpressions;

namespace Cases
{
    public static class C35RegexSink
    {
        public static void Run(string pattern)
        {
            new Regex(pattern);
        }
    }
}
""")],
    "c36": [("C36PathSink.cs", """using System.IO;

namespace Cases
{
    public static class C36PathSink
    {
        public static void Run(string path)
        {
            File.ReadAllText(path);
        }
    }
}
""")],
    "c37": [("C37ConsoleSink.cs", """using System;

namespace Cases
{
    public static class C37ConsoleSink
    {
        public static void Run(string message)
        {
            Console.WriteLine(message);
        }
    }
}
""")],
    "c38": [("C38RegexCapture.cs", """using System.Diagnostics;
using System.Text.RegularExpressions;

namespace Cases
{
    public static class C38RegexCapture
    {
        public static void Run(string body)
        {
            var m = Regex.Match(body, "name=([^&]+)");
            Process.Start(m.Groups[1].Value, "");
        }
    }
}
""")],
    "c39": [("C39AliasSink.cs", """using F = System.IO.File;

namespace Cases
{
    public static class C39AliasSink
    {
        public static void Run(string path)
        {
            F.ReadAllText(path);
        }
    }
}
""")],
    "c40": [("C40ReturnedClosure.cs", """using System;
using System.Diagnostics;

namespace Cases
{
    public static class C40ReturnedClosure
    {
        public static Action<string> MakeHandler()
        {
            return cmd => Process.Start(cmd, "");
        }
    }
}
""")],
    "c41": [("C41Formatted.cs", """using System;
using System.Diagnostics;

namespace Cases
{
    public static class C41Formatted
    {
        public static void Run()
        {
            Process.Start(string.Format("ls {0}", Environment.GetEnvironmentVariable("CMD")));
        }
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
            # Every case's TYPE names carry the case id: the cases share one
            # namespace, and two types of the same name in one namespace do
            # not compile.
            source = naming.rename(source, case_id.upper(), naming.CSHARP_IDS)
            with io.open(os.path.join(ROOT, name), "w", encoding="utf-8",
                         newline="\n") as handle:
                handle.write(source)
            count += 1
    print("%s: %d cases, %d files" % (ROOT, len(CASES), count))
    # The SQL case names System.Data.SqlClient, a package the front end's
    # reference assemblies do not carry.  The side car names the type from
    # the forwarding table of the assemblies it does have, so the sink is
    # reached and the case is covered.
    write_manifest(ROOT, manifest_for(sql=True, xss=True,
                                   extra={"c37": [LOG, PRIVACY]}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
