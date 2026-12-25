# -*- coding: utf-8 -*-
"""The Kotlin and Scala case corpora: 30 cases each.

usage: gen_jvm2.py
"""
import io
import os
import shutil
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import paths  # noqa: E402
from corpus import PRIVACY, manifest_for, write_manifest  # noqa: E402
import naming  # noqa: E402

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

ROOT = paths.CASES

KOTLIN = {
    "c01": [("C01ParamToSink.kt", """package cases

import java.lang.ProcessBuilder

fun run(cmd: String) {
    ProcessBuilder(cmd).start()
}
""")],
    "c02": [("C02ReturnToSink.kt", """package cases

import java.lang.ProcessBuilder

fun read(): String = System.getenv("CMD") ?: ""

fun run() {
    val cmd = read()
    ProcessBuilder(cmd).start()
}
""")],
    "c03": [("C03FieldToSink.kt", """package cases

import java.lang.ProcessBuilder

class Box {
    var cmd: String = ""

    fun setCmd(value: String) {
        this.cmd = value
    }

    fun run() {
        ProcessBuilder(this.cmd).start()
    }
}
""")],
    "c04": [("C04ListToSink.kt", """package cases

import java.lang.ProcessBuilder

fun run(items: List<String>) {
    val first = items[0]
    ProcessBuilder(first).start()
}
""")],
    "c05": [("C05MapToSink.kt", """package cases

import java.lang.ProcessBuilder

fun run(table: Map<String, String>) {
    val value = table["k"] ?: ""
    ProcessBuilder(value).start()
}
""")],
    "c06": [("C06VirtualToSink.kt", """package cases

import java.lang.ProcessBuilder

interface Runner {
    fun run(cmd: String)
}

class Shell : Runner {
    override fun run(cmd: String) {
        ProcessBuilder(cmd).start()
    }
}

fun go(runner: Runner, cmd: String) {
    runner.run(cmd)
}
""")],
    "c07": [("C07SinkFile.kt", """package cases

import java.lang.ProcessBuilder

fun run() {
    val cmd = readHelper()
    ProcessBuilder(cmd).start()
}
"""), ("C07HelperFile.kt", """package cases

fun readHelper(): String = System.getenv("CMD") ?: ""
""")],
    "c08": [("C08SinkFile.kt", """package cases

import java.lang.ProcessBuilder

fun run(holder: Holder) {
    ProcessBuilder(holder.cmd).start()
}
"""), ("C08Holder.kt", """package cases

class Holder {
    var cmd: String = System.getenv("CMD") ?: ""
}
""")],
    "c09": [("C09TwoInstances.kt", """package cases

import java.lang.ProcessBuilder

class Box {
    var cmd: String = ""
}

fun run() {
    val tainted = Box()
    val clean = Box()
    tainted.cmd = System.getenv("CMD") ?: ""
    clean.cmd = "ls"
    ProcessBuilder(clean.cmd).start()
}
""")],
    "c10": [("C10Polymorphic.kt", """package cases

import java.lang.ProcessBuilder

open class Base {
    open fun handle(value: String) {
    }
}

class Child : Base() {
    override fun handle(value: String) {
        ProcessBuilder(value).start()
    }
}

fun run(target: Base, cmd: String) {
    target.handle(cmd)
}
""")],
    "c11": [("C11BranchJoin.kt", """package cases

import java.lang.ProcessBuilder

fun run(flag: Boolean) {
    val cmd: String
    if (flag) {
        cmd = System.getenv("CMD") ?: ""
    } else {
        cmd = "ls"
    }
    ProcessBuilder(cmd).start()
}
""")],
    "c12": [("C12ReassignedClean.kt", """package cases

import java.lang.ProcessBuilder

fun run() {
    var cmd = System.getenv("CMD") ?: ""
    cmd = "ls"
    ProcessBuilder(cmd).start()
}
""")],
    "c13": [("C13LoopCarried.kt", """package cases

import java.lang.ProcessBuilder

fun run() {
    var cmd = "ls"
    for (i in 0 until 3) {
        cmd = System.getenv("CMD") ?: ""
    }
    ProcessBuilder(cmd).start()
}
""")],
    "c14": [("C14TryCatch.kt", """package cases

import java.lang.ProcessBuilder

fun run() {
    val cmd = System.getenv("CMD") ?: ""
    try {
        ProcessBuilder(cmd).start()
    } catch (e: Exception) {
        ProcessBuilder(cmd).start()
    }
}
""")],
    "c15": [("C15SqlSink.kt", """package cases

import java.sql.Statement

fun run(statement: Statement, name: String) {
    statement.executeQuery("SELECT * FROM users WHERE name = '" + name + "'")
}
""")],
    "c16": [("C16ResponseWrite.kt", """package cases

import java.io.PrintWriter

fun run(out: PrintWriter, name: String) {
    out.println("<p>" + name + "</p>")
}
""")],
    "c17": [("C17OobTaintedIndex.kt", """package cases

fun run(data: IntArray, length: Int) {
    val value = data[length]
    println(value)
}
""")],
    "c18": [("C18OobConstant.kt", """package cases

fun run() {
    val data = intArrayOf(1, 2, 3)
    val value = data[5]
    println(value)
}
""")],
    "c19": [("C19NullDeref.kt", """package cases

fun maybe(): String? = null

fun run() {
    val value = maybe()
    println(value!!.length)
}
""")],
    "c20": [("C20NullChecked.kt", """package cases

fun maybe(): String? = null

fun run() {
    val value = maybe()
    if (value == null) {
        return
    }
    println(value.length)
}
""")],
    "c21": [("C21FunctionValue.kt", """package cases

import java.lang.ProcessBuilder
import java.util.function.Consumer

fun run(cmd: String) {
    val action = Consumer<String> { value -> ProcessBuilder(value).start() }
    action.accept(cmd)
}
""")],
    "c22": [("C22TwoHops.kt", """package cases

import java.lang.ProcessBuilder

fun first(value: String): String = value

fun second(value: String): String = first(value)

fun run(cmd: String) {
    ProcessBuilder(second(cmd)).start()
}
""")],
    "c23": [("C23ControlLiteral.kt", """package cases

import java.lang.ProcessBuilder

fun run() {
    ProcessBuilder("ls -la").start()
}
""")],
    "c24": [("C24ControlNonSink.kt", """package cases

fun run(cmd: String): String = cmd.uppercase()
""")],
    "c25": [("C25CapturedWrite.kt", """package cases

import java.lang.ProcessBuilder

class C25CapturedWrite {
    var cmd: String = "ls"

    fun run() {
        val action = { this.cmd = System.getenv("CMD") ?: "" }
        action()
        ProcessBuilder(cmd).start()
    }
}
""")],
    "c26": [("C26LocalContainer.kt", """package cases

import java.lang.ProcessBuilder

fun run() {
    val items = mutableListOf<String>()
    items.add(System.getenv("CMD") ?: "")
    ProcessBuilder(items[0]).start()
}
""")],
    "c27": [("C27Accessor.kt", """package cases

import java.lang.ProcessBuilder

class Box {
    var cmd: String = ""

    fun setCmd(value: String) {
        this.cmd = value
    }

    fun getCmd(): String = this.cmd
}

fun run() {
    val holder = Box()
    holder.setCmd(System.getenv("CMD") ?: "")
    ProcessBuilder(holder.getCmd()).start()
}
""")],
    "c28": [("C28Global.kt", """package cases

import java.lang.ProcessBuilder

var cmd: String = ""

fun store() {
    cmd = System.getenv("CMD") ?: ""
}

fun run() {
    store()
    ProcessBuilder(cmd).start()
}
""")],
    "c29": [("C29Concatenated.kt", """package cases

import java.lang.ProcessBuilder

fun run() {
    ProcessBuilder("ls " + (System.getenv("CMD") ?: "")).start()
}
""")],
    "c31": [("C31ConstructorSink.kt", """package cases

import java.lang.ProcessBuilder

fun run(cmd: String) {
    ProcessBuilder(cmd)
}
""")],
    "c30": [("C30NestedField.kt", """package cases

import java.lang.ProcessBuilder

class Inner {
    var cmd: String = ""
}

class Outer {
    var inner: Inner = Inner()
}

fun run() {
    val outer = Outer()
    outer.inner.cmd = System.getenv("CMD") ?: ""
    ProcessBuilder(outer.inner.cmd).start()
}
""")],
    "c33": [("C33LogSink.kt", """package cases

import java.util.logging.Level
import java.util.logging.Logger

fun run(message: String) {
    Logger.getLogger("cases").log(Level.INFO, message)
}
""")],
    "c34": [("C34FormatString.kt", """package cases

fun run(format: String) {
    String.format(format)
}
""")],
    "c35": [("C35RegexSink.kt", """package cases

fun run(pattern: String) {
    pattern.toRegex()
}
""")],
    "c36": [("C36PathSink.kt", """package cases

import java.io.File

fun run(file: File) {
    file.readText()
}
""")],
    "c37": [("C37ConsoleSink.kt", """package cases

fun run(message: String) {
    println(message)
}
""")],
    "c38": [("C38RegexCapture.kt", """package cases

import java.util.regex.Matcher
import java.util.regex.Pattern

fun run(body: String) {
    val m = Pattern.compile("name=([^&]+)").matcher(body)
    Runtime.getRuntime().exec(m.group(1))
}
""")],
    "c39": [("C39AliasSink.kt", """package cases

import java.io.File as F

fun run(path: String) {
    F(path)
}
""")],
    "c40": [("C40ReturnedClosure.kt", """package cases

fun make_handler(): (String) -> Unit {
    return { cmd -> Runtime.getRuntime().exec(cmd) }
}
""")],
    "c41": [("C41Formatted.kt", """package cases

import java.lang.ProcessBuilder

fun run() {
    ProcessBuilder(String.format("ls %s", System.getenv("CMD") ?: "")).start()
}
""")],
}

SCALA = {
    "c01": [("C01ParamToSink.scala", """package cases

import scala.sys.process._

object C01ParamToSink {
  def run(cmd: String): Unit = {
    ProcessBuilder(cmd).run()
  }
}
""")],
    "c02": [("C02ReturnToSink.scala", """package cases

import scala.sys.process._

object C02ReturnToSink {
  def read(): String = sys.getenv("CMD")

  def run(): Unit = {
    val cmd = read()
    ProcessBuilder(cmd).run()
  }
}
""")],
    "c03": [("C03FieldToSink.scala", """package cases

import scala.sys.process._

class C03FieldToSink {
  var cmd: String = ""

  def setCmd(value: String): Unit = {
    this.cmd = value
  }

  def run(): Unit = {
    ProcessBuilder(this.cmd).run()
  }
}
""")],
    "c04": [("C04ListToSink.scala", """package cases

import scala.sys.process._

object C04ListToSink {
  def run(items: List[String]): Unit = {
    val first = items(0)
    ProcessBuilder(first).run()
  }
}
""")],
    "c05": [("C05MapToSink.scala", """package cases

import scala.sys.process._

object C05MapToSink {
  def run(table: Map[String, String]): Unit = {
    val value = table("k")
    ProcessBuilder(value).run()
  }
}
""")],
    "c06": [("C06VirtualToSink.scala", """package cases

import scala.sys.process._

trait Runner {
  def run(cmd: String): Unit
}

class Shell extends Runner {
  def run(cmd: String): Unit = {
    ProcessBuilder(cmd).run()
  }
}

object C06VirtualToSink {
  def go(runner: Runner, cmd: String): Unit = {
    runner.run(cmd)
  }
}
""")],
    "c07": [("C07SinkFile.scala", """package cases

import scala.sys.process._

object C07SinkFile {
  def run(): Unit = {
    val cmd = C07HelperFile.read()
    ProcessBuilder(cmd).run()
  }
}
"""), ("C07HelperFile.scala", """package cases

object C07HelperFile {
  def read(): String = sys.getenv("CMD")
}
""")],
    "c08": [("C08SinkFile.scala", """package cases

import scala.sys.process._

object C08SinkFile {
  def run(holder: C08Holder): Unit = {
    ProcessBuilder(holder.cmd).run()
  }
}
"""), ("C08Holder.scala", """package cases

class C08Holder {
  var cmd: String = sys.getenv("CMD")
}
""")],
    "c09": [("C09TwoInstances.scala", """package cases

import scala.sys.process._

class Box {
  var cmd: String = ""
}

object C09TwoInstances {
  def run(): Unit = {
    val tainted = new Box
    val clean = new Box
    tainted.cmd = sys.getenv("CMD")
    clean.cmd = "ls"
    ProcessBuilder(clean.cmd).run()
  }
}
""")],
    "c10": [("C10Polymorphic.scala", """package cases

import scala.sys.process._

class Base {
  def handle(value: String): Unit = {}
}

class Child extends Base {
  override def handle(value: String): Unit = {
    ProcessBuilder(value).run()
  }
}

object C10Polymorphic {
  def run(target: Base, cmd: String): Unit = {
    target.handle(cmd)
  }
}
""")],
    "c11": [("C11BranchJoin.scala", """package cases

import scala.sys.process._

object C11BranchJoin {
  def run(flag: Boolean): Unit = {
    var cmd = "ls"
    if (flag) {
      cmd = sys.getenv("CMD")
    }
    ProcessBuilder(cmd).run()
  }
}
""")],
    "c12": [("C12ReassignedClean.scala", """package cases

import scala.sys.process._

object C12ReassignedClean {
  def run(): Unit = {
    var cmd = sys.getenv("CMD")
    cmd = "ls"
    ProcessBuilder(cmd).run()
  }
}
""")],
    "c13": [("C13LoopCarried.scala", """package cases

import scala.sys.process._

object C13LoopCarried {
  def run(): Unit = {
    var cmd = "ls"
    for (_ <- 0 until 3) {
      cmd = sys.getenv("CMD")
    }
    ProcessBuilder(cmd).run()
  }
}
""")],
    "c14": [("C14TryCatch.scala", """package cases

import scala.sys.process._

object C14TryCatch {
  def run(): Unit = {
    val cmd = sys.getenv("CMD")
    try {
      ProcessBuilder(cmd).run()
    } catch {
      case e: Exception => ProcessBuilder(cmd).run()
    }
  }
}
""")],
    "c15": [("C15SqlSink.scala", """package cases

import java.sql.Statement

object C15SqlSink {
  def run(statement: Statement, name: String): Unit = {
    statement.executeQuery("SELECT * FROM users WHERE name = '" + name + "'")
  }
}
""")],
    "c16": [("C16ResponseWrite.scala", """package cases

import java.io.PrintWriter

object C16ResponseWrite {
  def run(out: PrintWriter, name: String): Unit = {
    out.println("<p>" + name + "</p>")
  }
}
""")],
    "c17": [("C17OobTaintedIndex.scala", """package cases

object C17OobTaintedIndex {
  def run(data: Array[Int], length: Int): Unit = {
    val value = data(length)
    println(value)
  }
}
""")],
    "c18": [("C18OobConstant.scala", """package cases

object C18OobConstant {
  def run(): Unit = {
    val data = Array(1, 2, 3)
    val value = data(5)
    println(value)
  }
}
""")],
    "c19": [("C19NullDeref.scala", """package cases

object C19NullDeref {
  def maybe(): String = null

  def run(): Unit = {
    val value = maybe()
    println(value.length)
  }
}
""")],
    "c20": [("C20NullChecked.scala", """package cases

object C20NullChecked {
  def maybe(): String = null

  def run(): Unit = {
    val value = maybe()
    if (value == null) {
      return
    }
    println(value.length)
  }
}
""")],
    "c21": [("C21FunctionValue.scala", """package cases

import scala.sys.process._

object C21FunctionValue {
  def run(cmd: String): Unit = {
    val action: String => Unit = value => ProcessBuilder(value).run()
    action(cmd)
  }
}
""")],
    "c22": [("C22TwoHops.scala", """package cases

import scala.sys.process._

object C22TwoHops {
  def first(value: String): String = value

  def second(value: String): String = first(value)

  def run(cmd: String): Unit = {
    ProcessBuilder(second(cmd)).run()
  }
}
""")],
    "c23": [("C23ControlLiteral.scala", """package cases

import scala.sys.process._

object C23ControlLiteral {
  def run(): Unit = {
    ProcessBuilder("ls -la").run()
  }
}
""")],
    "c24": [("C24ControlNonSink.scala", """package cases

object C24ControlNonSink {
  def run(cmd: String): String = cmd.toUpperCase
}
""")],
    "c25": [("C25CapturedWrite.scala", """package cases

import scala.sys.process._

class C25CapturedWrite {
  var cmd: String = "ls"

  def run(): Unit = {
    val action = () => { this.cmd = sys.getenv("CMD") }
    action()
    ProcessBuilder(cmd).run()
  }
}
""")],
    "c26": [("C26LocalContainer.scala", """package cases

import scala.sys.process._

object C26LocalContainer {
  def run(): Unit = {
    val items = Array(sys.getenv("CMD"))
    ProcessBuilder(items(0)).run()
  }
}
""")],
    "c27": [("C27Accessor.scala", """package cases

import scala.sys.process._

class Box {
  var cmd: String = ""

  def setCmd(value: String): Unit = {
    this.cmd = value
  }

  def getCmd(): String = this.cmd
}

object C27Accessor {
  def run(): Unit = {
    val holder = new Box
    holder.setCmd(sys.getenv("CMD"))
    ProcessBuilder(holder.getCmd()).run()
  }
}
""")],
    "c28": [("C28Global.scala", """package cases

import scala.sys.process._

object C28Global {
  var cmd: String = ""

  def store(): Unit = {
    cmd = sys.getenv("CMD")
  }

  def run(): Unit = {
    store()
    ProcessBuilder(cmd).run()
  }
}
""")],
    "c29": [("C29Concatenated.scala", """package cases

import scala.sys.process._

object C29Concatenated {
  def run(): Unit = {
    ProcessBuilder("ls " + sys.getenv("CMD")).run()
  }
}
""")],
    "c31": [("C31ConstructorSink.scala", """package cases

object C31ConstructorSink {
  def run(cmd: String): Unit = {
    new java.lang.ProcessBuilder(cmd)
  }
}
""")],
    "c30": [("C30NestedField.scala", """package cases

import scala.sys.process._

class Inner {
  var cmd: String = ""
}

class Outer {
  var inner: Inner = new Inner
}

object C30NestedField {
  def run(): Unit = {
    val outer = new Outer
    outer.inner.cmd = sys.getenv("CMD")
    ProcessBuilder(outer.inner.cmd).run()
  }
}
""")],
    "c33": [("C33LogSink.scala", """package cases

import java.util.logging.Level
import java.util.logging.Logger

object C33LogSink {
  def run(message: String): Unit = {
    Logger.getLogger("cases").log(Level.INFO, message)
  }
}
""")],
    "c34": [("C34FormatString.scala", """package cases

object C34FormatString {
  def run(format: String): Unit = {
    String.format(format)
  }
}
""")],
    "c35": [("C35RegexSink.scala", """package cases

object C35RegexSink {
  def run(pattern: String): Unit = {
    java.util.regex.Pattern.compile(pattern)
  }
}
""")],
    "c36": [("C36PathSink.scala", """package cases

object C36PathSink {
  def run(path: String): Unit = {
    new java.io.File(path)
  }
}
""")],
    "c37": [("C37ConsoleSink.scala", """package cases

object C37ConsoleSink {
  def run(message: String): Unit = {
    println(message)
  }
}
""")],
    "c38": [("C38RegexCapture.scala", """package cases

object C38RegexCapture {
  def run(body: String): Unit = {
    val m = "name=([^&]+)".r.findFirstMatchIn(body)
    Runtime.getRuntime().exec(m.get.group(1))
  }
}
""")],
    "c39": [("C39AliasSink.scala", """package cases

import java.io.{File => F}

object C39AliasSink {
  def run(path: String): Unit = {
    new F(path)
  }
}
""")],
    "c40": [("C40ReturnedClosure.scala", """package cases

object C40ReturnedClosure {
  def make_handler(): String => java.lang.Process = {
    cmd => Runtime.getRuntime().exec(cmd)
  }
}
""")],
    "c41": [("C41Formatted.scala", """package cases

import scala.sys.process._

object C41Formatted {
  def run(): Unit = {
    ProcessBuilder(String.format("ls %s", sys.getenv("CMD"))).run()
  }
}
""")],
}


def write_language(language, cases, identifiers, sink_old, sink_new, drop,
                   extra=None):
    directory = os.path.join(ROOT, language)
    if os.path.isdir(directory):
        shutil.rmtree(directory)
    os.makedirs(directory)
    count = 0
    for case_id in sorted(cases):
        for name, source in cases[case_id]:
            # The command sink is the spelling this language's front end can
            # actually name; see naming.py for the measurement behind it.  It
            # is swapped BEFORE the renaming, because the old spelling ends
            # in a method called `run` that the renaming would also touch.
            source = sink_old.sub(sink_new, source)
            # Every case's top-level names carry the case id, so the
            # thirty cases can share one package without overwriting
            # each other.
            source = naming.rename(source, case_id.upper(), identifiers)
            source = naming.drop_lines(source, drop)
            if extra is not None:
                source = extra.sub(naming.SCALA_ENV_NEW, source)
            with io.open(os.path.join(directory, name), "w", encoding="utf-8",
                         newline="\n") as handle:
                handle.write(source)
            count += 1
    print("%-8s %d cases, %d files" % (language, len(cases), count))
    write_manifest(directory, manifest_for(sql=True, xss=True,
                                     extra={"c37": PRIVACY}))
    return count


def main():
    write_language("kotlin", KOTLIN, naming.KOTLIN_IDS,
                   naming.KOTLIN_SINK_OLD, naming.KOTLIN_SINK_NEW,
                   ["import java.lang.ProcessBuilder"])
    write_language("scala", SCALA, naming.SCALA_IDS,
                   naming.SCALA_SINK_OLD, naming.SCALA_SINK_NEW,
                   ["import scala.sys.process._"], naming.SCALA_ENV_OLD)
    return 0


if __name__ == "__main__":
    sys.exit(main())
