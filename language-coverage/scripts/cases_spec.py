# -*- coding: utf-8 -*-
"""The case catalogue: 30 cases per language, shared across the languages.

Every case has an id, the CAPABILITY it exercises, the RULE kind it targets,
what the engine is EXPECTED to do, and a one-line description of the shape.
The languages differ in syntax, not in intent, so the same id means the same
shape in every language.

  capability : interproc | crossfile | points-to | domain | rule | funcvalue | control
  rule       : which defect class the flow targets (command / sql / xss / oob / null)
  expect     : finding | none
"""

CASES = [
    ("c01", "interproc", "command", "finding",
     "a parameter reaches the command sink"),
    ("c02", "interproc", "command", "finding",
     "a helper's return value reaches the command sink"),
    ("c03", "interproc", "command", "finding",
     "a field written by a setter reaches the command sink"),
    ("c04", "interproc", "command", "finding",
     "a list element reaches the command sink"),
    ("c05", "interproc", "command", "finding",
     "a map value reaches the command sink"),
    ("c06", "interproc", "command", "finding",
     "a virtual call reaches the command sink through the abstract type"),
    ("c07", "crossfile", "command", "finding",
     "a helper in another file reaches the command sink"),
    ("c08", "crossfile", "command", "finding",
     "a field set in another file reaches the command sink"),
    ("c09", "points-to", "command", "none",
     "two instances of one class: only the tainted one is used at the sink"),
    ("c10", "points-to", "command", "finding",
     "a polymorphic receiver passes the tainted value to the concrete type"),
    ("c11", "domain", "command", "finding",
     "the value is tainted on one branch and the sink is on that branch"),
    ("c12", "domain", "command", "none",
     "the value is tainted and then replaced by a clean one before the sink"),
    ("c13", "domain", "command", "finding",
     "the value is tainted inside a loop and used after the loop"),
    ("c14", "domain", "command", "finding",
     "the value is tainted in a try and used in the catch"),
    ("c15", "rule", "sql", "finding",
     "the tainted value reaches the SQL sink"),
    ("c16", "rule", "xss", "finding",
     "the tainted value reaches the response write"),
    ("c17", "rule", "oob", "finding",
     "an index derived from a tainted length reaches the array access"),
    ("c18", "rule", "oob", "finding",
     "a constant index is one past the end of the array"),
    ("c19", "rule", "null", "finding",
     "a method that may return null is dereferenced"),
    ("c20", "rule", "null", "none",
     "the value is null-checked before it is dereferenced"),
    ("c21", "funcvalue", "command", "finding",
     "a callback passed as a value carries the taint into the sink"),
    ("c22", "interproc", "command", "finding",
     "the taint crosses two calls before it reaches the sink"),
    ("c23", "control", "command", "none",
     "the sink's argument is a literal"),
    ("c24", "control", "command", "none",
     "the tainted value reaches a call that is not a sink"),
    ("c25", "funcvalue", "command", "finding",
     "a callback writes a field of its object; the caller sends it to the sink"),
    ("c26", "points-to", "command", "finding",
     "the tainted value is put in a container and read back out of it"),
    ("c27", "interproc", "command", "finding",
     "a setter writes the field and a getter reads it back"),
    ("c28", "crossfile", "command", "finding",
     "one function stores the tainted value in a global; another reads it"),
    ("c29", "domain", "command", "finding",
     "the tainted value is concatenated into the command string"),
    ("c30", "points-to", "command", "finding",
     "the tainted value is written to a field of a field"),
    ("c31", "rule", "command", "finding",
     "the tainted value is the argument of a construction, and the construction "
     "is the command sink"),
    ("c33", "rule", "log", "finding",
     "the tainted value reaches the log sink"),
    ("c34", "rule", "format", "finding",
     "the tainted value reaches the format-string sink"),
    ("c35", "rule", "regex", "finding",
     "the tainted value reaches the regex sink"),
    ("c36", "rule", "path", "finding",
     "the tainted value reaches the file-path sink"),
]

BY_ID = {case[0]: case for case in CASES}
