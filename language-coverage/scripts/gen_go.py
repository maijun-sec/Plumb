# -*- coding: utf-8 -*-
"""The Go case corpus: 30 cases.

usage: gen_go.py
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

ROOT = os.path.join(paths.CASES, "go")

CASES = {
    "c01": [("c01_param_to_sink.go", """package cases

import "os/exec"

func run(cmd string) {
	exec.Command(cmd).Run()
}
""")],
    "c02": [("c02_return_to_sink.go", """package cases

import (
	"os"
	"os/exec"
)

func read() string {
	return os.Getenv("CMD")
}

func run() {
	cmd := read()
	exec.Command(cmd).Run()
}
""")],
    "c03": [("c03_field_to_sink.go", """package cases

import "os/exec"

type Box struct {
	cmd string
}

func (b *Box) setCmd(value string) {
	b.cmd = value
}

func (b *Box) run() {
	exec.Command(b.cmd).Run()
}
""")],
    "c04": [("c04_list_to_sink.go", """package cases

import "os/exec"

func run(items []string) {
	first := items[0]
	exec.Command(first).Run()
}
""")],
    "c05": [("c05_map_to_sink.go", """package cases

import "os/exec"

func run(table map[string]string) {
	value := table["k"]
	exec.Command(value).Run()
}
""")],
    "c06": [("c06_virtual_to_sink.go", """package cases

import "os/exec"

type Runner interface {
	Run(cmd string)
}

type Shell struct{}

func (s Shell) Run(cmd string) {
	exec.Command(cmd).Run()
}

func go(runner Runner, cmd string) {
	runner.Run(cmd)
}
""")],
    "c07": [("c07_sink_file.go", """package cases

import "os/exec"

func run() {
	cmd := readHelper()
	exec.Command(cmd).Run()
}
"""), ("c07_helper_file.go", """package cases

import "os"

func readHelper() string {
	return os.Getenv("CMD")
}
""")],
    "c08": [("c08_sink_file.go", """package cases

import "os/exec"

func run(holder *Holder) {
	exec.Command(holder.cmd).Run()
}
"""), ("c08_holder.go", """package cases

import "os"

type Holder struct {
	cmd string
}

func NewHolder() *Holder {
	return &Holder{cmd: os.Getenv("CMD")}
}
""")],
    "c09": [("c09_two_instances.go", """package cases

import (
	"os"
	"os/exec"
)

type Box struct {
	cmd string
}

func run() {
	tainted := &Box{cmd: os.Getenv("CMD")}
	clean := &Box{cmd: "ls"}
	exec.Command(clean.cmd).Run()
}
""")],
    "c10": [("c10_polymorphic.go", """package cases

import "os/exec"

type Base interface {
	Handle(value string)
}

type Child struct{}

func (c Child) Handle(value string) {
	exec.Command(value).Run()
}

func run(target Base, cmd string) {
	target.Handle(cmd)
}
""")],
    "c11": [("c11_branch_join.go", """package cases

import (
	"os"
	"os/exec"
)

func run(flag bool) {
	var cmd string
	if flag {
		cmd = os.Getenv("CMD")
	} else {
		cmd = "ls"
	}
	exec.Command(cmd).Run()
}
""")],
    "c12": [("c12_reassigned_clean.go", """package cases

import (
	"os"
	"os/exec"
)

func run() {
	cmd := os.Getenv("CMD")
	cmd = "ls"
	exec.Command(cmd).Run()
}
""")],
    "c13": [("c13_loop_carried.go", """package cases

import (
	"os"
	"os/exec"
)

func run() {
	cmd := "ls"
	for i := 0; i < 3; i++ {
		cmd = os.Getenv("CMD")
	}
	exec.Command(cmd).Run()
}
""")],
    "c14": [("c14_try_catch.go", """package cases

import (
	"os"
	"os/exec"
)

func run() {
	cmd := os.Getenv("CMD")
	defer func() {
		if r := recover(); r != nil {
			exec.Command(cmd).Run()
		}
	}()
	exec.Command(cmd).Run()
}
""")],
    "c15": [("c15_sql_sink.go", """package cases

import "database/sql"

func run(db *sql.DB, name string) {
	row := db.QueryRow("SELECT * FROM users WHERE name = '" + name + "'")
	_ = row
}
""")],
    "c16": [("c16_response_write.go", """package cases

import (
	"fmt"
	"net/http"
)

func run(w http.ResponseWriter, name string) {
	fmt.Fprintf(w, "<p>"+name+"</p>")
}
""")],
    "c17": [("c17_oob_tainted_index.go", """package cases

func run(data []int, length int) {
	value := data[length]
	_ = value
}
""")],
    "c18": [("c18_oob_constant.go", """package cases

func run() {
	data := []int{1, 2, 3}
	value := data[5]
	_ = value
}
""")],
    "c19": [("c19_null_deref.go", """package cases

type Holder struct {
	cmd string
}

func maybe() *Holder {
	return nil
}

func run() {
	value := maybe()
	_ = value.cmd
}
""")],
    "c20": [("c20_null_checked.go", """package cases

type Holder struct {
	cmd string
}

func maybe() *Holder {
	return nil
}

func run() {
	value := maybe()
	if value == nil {
		return
	}
	_ = value.cmd
}
""")],
    "c21": [("c21_function_value.go", """package cases

import "os/exec"

func apply(action func(string), value string) {
	action(value)
}

func run(cmd string) {
	apply(func(s string) {
		exec.Command(s).Run()
	}, cmd)
}
""")],
    "c22": [("c22_two_hops.go", """package cases

import "os/exec"

func first(value string) string {
	return value
}

func second(value string) string {
	return first(value)
}

func run(cmd string) {
	exec.Command(second(cmd)).Run()
}
""")],
    "c23": [("c23_control_literal.go", """package cases

import "os/exec"

func run() {
	exec.Command("ls -la").Run()
}
""")],
    "c24": [("c24_control_non_sink.go", """package cases

import "strings"

func run(cmd string) string {
	return strings.ToUpper(cmd)
}
""")],
    "c25": [("c25_captured_write.go", """package cases

import (
	"os"
	"os/exec"
)

type Runner struct {
	cmd string
}

func (r *Runner) run() {
	action := func() {
		r.cmd = os.Getenv("CMD")
	}
	action()
	exec.Command(r.cmd).Run()
}
""")],
    "c26": [("c26_local_container.go", """package cases

import (
	"os"
	"os/exec"
)

func run() {
	items := []string{os.Getenv("CMD")}
	exec.Command(items[0]).Run()
}
""")],
    "c27": [("c27_accessor.go", """package cases

import (
	"os"
	"os/exec"
)

type Box struct {
	cmd string
}

func (b *Box) SetCmd(value string) {
	b.cmd = value
}

func (b *Box) GetCmd() string {
	return b.cmd
}

func run() {
	holder := &Box{}
	holder.SetCmd(os.Getenv("CMD"))
	exec.Command(holder.GetCmd()).Run()
}
""")],
    "c28": [("c28_global.go", """package cases

import (
	"os"
	"os/exec"
)

var cmd string

func store() {
	cmd = os.Getenv("CMD")
}

func run() {
	store()
	exec.Command(cmd).Run()
}
""")],
    "c29": [("c29_concatenated.go", """package cases

import (
	"os"
	"os/exec"
)

func run() {
	exec.Command("ls " + os.Getenv("CMD")).Run()
}
""")],
    "c30": [("c30_nested_field.go", """package cases

import (
	"os"
	"os/exec"
)

type Inner struct {
	cmd string
}

type Outer struct {
	inner Inner
}

func run() {
	outer := Outer{}
	outer.inner.cmd = os.Getenv("CMD")
	exec.Command(outer.inner.cmd).Run()
}
""")],
    "c33": [("c33_log_sink.go", """package cases

import "log"

func run(message string) {
	log.Printf(message)
}
""")],
    "c34": [("c34_format_string.go", """package cases

import "fmt"

func run(format string) {
	fmt.Sprintf(format)
}
""")],
    "c35": [("c35_regex_sink.go", """package cases

import "regexp"

func run(pattern string) {
	regexp.MustCompile(pattern)
}
""")],
    "c36": [("c36_path_sink.go", """package cases

import "os"

func run(path string) {
	os.ReadFile(path)
}
""")],
    "c37": [("c37_console_sink.go", """package cases

import "fmt"

func run(message string) {
	fmt.Println(message)
}
""")],
    "c38": [("c38_regex_capture.go", """package cases

import (
	"os/exec"
	"regexp"
)

func run(body string) {
	m := regexp.MustCompile(`name=([^&]+)`).FindStringSubmatch(body)
	exec.Command("sh", "-c", m[1]).Run()
}
""")],
    "c39": [("c39_alias_sink.go", """package cases

import osalias "os"

func run(path string) {
	osalias.ReadFile(path)
}
""")],
    "c40": [("c40_returned_closure.go", """package cases

import "os/exec"

func make_handler() func(string) {
	return func(cmd string) {
		exec.Command(cmd).Run()
	}
}
""")],
    "c41": [("c41_formatted.go", """package cases

import (
	"fmt"
	"os"
	"os/exec"
)

func run() {
	exec.Command(fmt.Sprintf("ls %s", os.Getenv("CMD"))).Run()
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
            # cases can share one package without overwriting each other.
            source = naming.rename(source, case_id.upper(), naming.GO_IDS)
            with io.open(os.path.join(ROOT, name), "w", encoding="utf-8",
                         newline="\n") as handle:
                handle.write(source)
            count += 1
    # The Go front end reads a PROJECT: the module the file belongs to, and
    # every package in it.  Without a module file the whole project cannot be
    # opened and nothing is analysed at all.
    with io.open(os.path.join(ROOT, "go.mod"), "w", encoding="utf-8",
                 newline="\n") as handle:
        handle.write("module example.com/cases\n\ngo 1.21\n")
    print("%s: %d cases, %d files" % (ROOT, len(CASES), count))
    # c31 asks for a CONSTRUCTION that the catalogue names as a
    # command sink.  This language's catalogue names none, so the
    # case does not apply here: the shape is the language's, and the
    # entry for it is missing.
    write_manifest(ROOT, manifest_for(sql=True, xss=True,
                               extra={"c31": None, "c37": PRIVACY}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
