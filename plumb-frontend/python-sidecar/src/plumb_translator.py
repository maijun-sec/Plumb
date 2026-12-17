"""The translator: Python 3 source -> Plumb's TAC IR.

WHAT THIS IS. A frontend lowers a source language into the TAC, the
three-address instruction stream the analysis engine consumes. The TAC is
language-neutral: it says "move", "call", "read a field", "index a
container", and nothing about what a variable means.

THE PARSER. CPython's own ``ast`` module parses the source. That is the
reference implementation's parser -- the one that decides what Python 3
means -- and it is in the standard library, so the sidecar needs nothing
installed.

THE ONE LANGUAGE-SPECIFIC DECISION. In Python an object is a NAMESPACE,
not a record: ``obj.user_id`` and ``obj["user_id"]`` are the same location,
and ``items[0]`` is ``items["0"]``. So an attribute access is lowered as a
CONTAINER ACCESS with a string key -- an ARRAYLOAD / ARRAYSTORE whose index
operand is the key -- and not as a field access. The engine's keyed
namespace is what gives that access its identity: the pair (object, key).

THE OTHER LANGUAGE-SPECIFIC DECISION. Python resolves a call by NAME, and
the name is what the sink catalogue matches on. ``os.system(cmd)`` and
``from os import system; system(cmd)`` are the same function, so both
lower to the same callee signature ``os.system/1``. The import statements
are therefore read, not merely executed: they are what makes a name
resolvable.

EVERY FAILURE IS REPORTED. A construct this translator cannot lower
becomes a problem on the function, and the affected value becomes a HAVOC.
It never becomes a silent "nothing to report": a sidecar that drops a
construct quietly would leave the engine believing the program had no
findings.
"""

import ast
import builtins
import re

from plumb_wire import (
    Const,
    DropImpact,
    Guard,
    Kind,
    LabelKind,
    MemberKind,
    Precision,
    Problem,
    ScopeKind,
    Type,
    const_op,
    var_op,
)

# The names Python's own runtime provides. A call to one of them is a call
# into the ``builtins`` module, and that is the owner the callee signature
# carries.
BUILTIN_NAMES = frozenset(dir(builtins))

# The names of the exceptions Python's own runtime provides.
#
# These are the classes a ``raise`` may name: a name that is not one of them
# and is not a class of the module's own is a FUNCTION, and a function's
# result is not an exception type. The engine matches a catch handler against
# the type of the raised value, so a name that is not an exception class says
# nothing about which handler would catch it.
BUILTIN_EXCEPTION_NAMES = frozenset(
    name
    for name in BUILTIN_NAMES
    if isinstance(getattr(builtins, name), type)
    and issubclass(getattr(builtins, name), BaseException)
)

# The names Python's own runtime provides as TYPES.
#
# A call to one of them MAKES an object of that type: `dict()` makes a
# dictionary and `int()` makes an integer. These are the classes the RUNTIME
# provides, so the side car can tell a built-in type from a class the module
# declares for itself -- and the two want different things said about them: a
# built-in type names the kind of the object a call makes, and a class of the
# program's own is a type the program says something about.
BUILTIN_TYPE_NAMES = frozenset(
    name
    for name in BUILTIN_NAMES
    if isinstance(getattr(builtins, name), type)
)

# The type a call of a BUILT-IN function returns.
#
# These are facts about the language, not declarations: `int(x)` returns an int
# whatever x is, and so does `len(x)`. A call of one of them therefore
# produces a value whose type the analysis knows, and the TAC says so -- the
# destination of the call carries the type.
#
# Only the functions whose result is the SAME TYPE for every argument are
# listed. `abs` is not one of them: `abs(3)` is an int and `abs(3.5)` is a
# float, and a table that had to pick one of the two would be wrong half the
# time. A function that is missing from this table has no known result type,
# and the destination of its call stays untyped -- which is the safe way to be
# wrong, because an untyped value is reported rather than dismissed.
BUILTIN_RETURN_TYPES = {
    # The type constructors.
    "int": "int",
    "str": "str",
    "bool": "bool",
    "float": "float",
    "bytes": "bytes",
    # The counts and the identities: an int, always.
    "len": "int",
    "id": "int",
    "ord": "int",
    "hash": "int",
    # The text: a str, always.
    "chr": "str",
    "repr": "str",
    "ascii": "str",
    "format": "str",
    "input": "str",
    "hex": "str",
    "oct": "str",
    "bin": "str",
    # The questions: a bool, always.
    "isinstance": "bool",
    "callable": "bool",
    "hasattr": "bool",
    # The containers.
    "list": "list",
    "tuple": "tuple",
    "set": "set",
    "frozenset": "frozenset",
    "dict": "dict",
    "sorted": "list",
}


def return_type_of_signature(signature):
    """The type a function's signature declares it returns.

    <p>A signature is ``owner.name(paramTypes):return``. The return part is
    what the source declared, and ``any`` means the source declared nothing.
    """
    if not signature:
        return None
    close = signature.rfind(")")
    if close < 0:
        return None
    tail = signature[close + 1 :]
    if not tail.startswith(":"):
        return None
    name = tail[1:].strip()
    if not name or name == "any":
        return None
    return name

# The owner of a CALL that stands in for something the TAC has no
# counterpart for.
#
# It is not a real package: a sink catalogue written against "os.system/1"
# must not match "<python>.len/1" by accident, and a checker that prints
# the callee can see at a glance that the call is a stand-in.
SYNTHETIC_OWNER = "<python>"

# The owner of a REAL call whose owner the front end could not determine.
#
# This is not the same thing as SYNTHETIC_OWNER. A stand-in stands in for a
# construct the TAC has no counterpart for; this owner says that the call is
# real and its receiver's owner is simply not knowable.
#
# The owner it used to carry was the MODULE the file belongs to, and that
# shape had two faults:
#
#   * it looked like a module path, so a sink catalogue written against a
#     module could claim the program's own file. A file called "logging.py"
#     whose "logger.error(value)" reached the catalogue's
#     "^logging\.(debug|info|...)\b" -- a finding against a program that
#     never called the logging module at all.
#   * it was a GUESS dressed as a fact. The owner of that call is not the
#     module the file belongs to; it is whatever the logger is, and the
#     front end could not tell.
#
# The angle brackets are the point: no module path can contain one, and every
# sink pattern in the catalogue is anchored at the start of the callee key,
# so a key that begins with one cannot be claimed by any of them.
#
# It is deliberately a different word from SYNTHETIC_OWNER: the two mean
# different things, and a report that shows one where the other is meant
# sends the reader to the wrong place.
UNKNOWN_OWNER = "<unknown>"

# The TAC's binary operators, by the AST's operator node.
#
# The key is the operator's NODE, not its spelling. A table keyed by the
# spelling has to be looked up with a string, and a lookup that always
# misses does not look like a lookup at all: every binary expression would
# become an unknown value, and the taint that flowed through it would stop
# there.
BINARY_OPERATORS = {
    ast.Add: "ADD",
    ast.Sub: "SUB",
    ast.Mult: "MUL",
    ast.Div: "DIV",
    ast.FloorDiv: "DIV",
    ast.Mod: "MOD",
    ast.Pow: "MUL",
    ast.LShift: "SHL",
    ast.RShift: "SHR",
    ast.BitOr: "OR",
    ast.BitXor: "XOR",
    ast.BitAnd: "AND",
}

# The operators the TAC does not have.
#
# Each is mapped onto the closest thing the TAC has and REPORTED: the
# function is still lowered -- the taint of the operands reaches the result
# either way -- but the reader is told that the operator in the TAC is not
# the operator in the source.
APPROXIMATED_OPERATORS = {
    ast.Pow: (
        "MUL",
        "the TAC has no power operator, so the power is modelled as a multiplication",
    ),
    ast.MatMult: (
        None,
        "the TAC has no matrix-multiplication operator, so the value is unknown",
    ),
}

# The comparison operators, by the AST's operator node.
COMPARISON_OPERATORS = {
    ast.Eq: "EQ",
    ast.NotEq: "NE",
    ast.Lt: "LT",
    ast.LtE: "LE",
    ast.Gt: "GT",
    ast.GtE: "GE",
    ast.Is: "EQ",
    ast.IsNot: "NE",
    # The membership tests: ``x in items`` asks whether the VALUE is one of
    # the items' values, and it is a comparison like any other. The TAC has
    # no membership operator, so it is modelled as an equality test.
    ast.In: "EQ",
    ast.NotIn: "NE",
}

# The TAC's unary operators, by the AST's operator node.
#
# There is no unary plus in the TAC, and there does not need to be: a
# unary plus is a no-op, so the operand is the result.
UNARY_OPERATORS = {
    ast.USub: "NEG",
    ast.Not: "NOT",
    ast.Invert: "BITNOT",
}

# The parameter names that mean "the receiver" in a method.
RECEIVER_NAMES = ("self", "cls")

# The value domain of a Python integer.
#
# Python's int is ARBITRARY precision: there is no width, so there is no
# bound to check against. A checker that treated it as a 64-bit integer
# would report an overflow that Python does not have.
UNBOUNDED_DOMAIN = {"domain": "UNBOUNDED"}

# The value domain of a Python float.
#
# A Python float is an IEEE 754 double, always.
FLOATING_DOMAIN = {"domain": "FLOATING", "bits": 53, "exponentBits": 11}


def precision_of(drops):
    """The precision a function carries, given its drops.

    A drop says what was lost. A drop that cost the function its SEMANTICS
    leaves it DEGRADED; a drop that cost it only its SHAPE leaves it
    LOWERED; a drop that cost one value, or one type, leaves it whole --
    because the analysis still knows everything it needs to know about every
    other value.
    """
    lowered = False
    for drop in drops or ():
        if drop["impact"] == DropImpact.SEMANTICS:
            return Precision.DEGRADED
        if drop["impact"] == DropImpact.STRUCTURE:
            lowered = True
    return Precision.LOWERED if lowered else Precision.FULL


def construct_of(kind, node):
    """The construct a problem names, when the problem does not name one.

    A construct is a stable word, so that a gate can compare the words the
    sidecar actually emits with the words the vocabulary lists.
    """
    node_class = type(node).__name__ if node is not None else "node"
    if kind == Problem.UNHANDLED_NODE:
        return "unhandled.%s" % node_class
    if kind in (Problem.PARSE, Problem.TRANSLATION):
        return "parse.%s" % node_class
    return "lowered.%s" % node_class


def impact_of_problem(kind):
    """The impact a problem kind has, when the problem does not say itself.

    A node the translator does not understand at all costs the function its
    semantics; a construct it understood but could not shape exactly costs
    it only its shape.
    """
    if kind == Problem.SOURCE_LOWERED:
        return DropImpact.STRUCTURE
    return DropImpact.SEMANTICS


def synthetic_signature(name, arity):
    """A synthetic callee key: ``<python>.name/arity``."""
    return "%s.%s/%d" % (SYNTHETIC_OWNER, name, arity)


class FunctionState:
    """One function's lowering state.

    The instruction list, the locals and the problems belong to the
    function being lowered, so they live here rather than on the
    translator.
    """

    def __init__(self, name, signature, enclosing_class, synthetic=False):
        self.name = name
        self.signature = signature
        self.enclosing_class = enclosing_class
        self.synthetic = synthetic
        # The name of the parameter that holds the CLASS, in a class method.
        # It is the class itself, so a call on it is a call on the class.
        self.class_receiver = None
        self.params = []
        self.locals = []
        self.instructions = []
        self.problems = []
        self.problem_counts = {}
        self.temp_counter = 0
        self.label_counter = 0
        self.label_prefix = ""
        # The AST node of the function being lowered, when there is one. A
        # call has to know which function it is written in: a closure can
        # only be called from inside the scope that created it.
        self.ast_node = None
        # The names this function's scope can see: what it binds, and what
        # the scopes around it bind. A name the MODULE binds is not in
        # here -- a global is not a capture.
        self.scope_names = set()
        # The closures this function's own variables hold, by variable
        # name. A call of such a variable has to reach the closure's body.
        self.lambda_by_var = {}
        # The types this function inferred for its own variables. Python has
        # no static types, so they come from the annotations and from the
        # few assignments that name a class.
        self.types = {}
        # The names this scope bound to a STRING. The `%` operator is a
        # formatting when its left operand is one and a modulo otherwise, and
        # a string literal says which one it is. This is kept apart from
        # `types` on purpose: a string is not a TYPE the TAC needs, it is
        # only the answer to "is this the left operand of a formatting".
        self.string_vars = set()
        # The names this scope binds that shadow a name from an outer scope.
        # Python decides the scope of a name when the function is compiled,
        # not when a statement runs, so a local named after one of the
        # module's own classes is that local EVERYWHERE in the function.
        self.shadowed_names = set()
        self.break_label = None
        self.continue_label = None
        # What this function IS inside its owner: a method, the constructor,
        # or the function that runs a class body's field initializers.
        self.member_kind = MemberKind.METHOD
        # The declared parameters, with the facts a declaration carries and
        # a positional list cannot: whether a parameter is keyword-only,
        # variadic, or taken by reference.
        self.parameters = []
        # The names this function binds in a scope that is not its own.
        self.scope_bindings = []
        # The exception regions this function contains.
        self.try_regions = []
        # The branch regions: the match dispatches, with their cases.
        self.branch_regions = []
        # The annotations: the five channels the IR has.
        self.class_annotations = []
        self.method_annotations = []
        self.field_annotations = []
        self.param_annotations = []
        self.annotation_values = {}
        # The drops: what this translator could not lower, and what that
        # cost.
        self.drops = []
        self.drop_counts = {}
        # The label kinds, by label name, so that a jump can say what it
        # jumps to.
        self.label_kinds = {}
        # The scope ids, by label name, so that a jump and its target agree.
        self.label_scopes = {}
        # The counter that names the scopes.
        self.scope_counter = 0
        # The stack of enclosing loops, so that a ``break`` knows which one
        # it leaves.
        self.loop_stack = []
        # The ``finally`` blocks this function is inside, innermost last. A
        # ``return`` inside a ``try`` has to run them before it leaves.
        self.finally_stack = []
        # The class this function's code is in, when it is one.
        self.super_type = None
        # The labels a generator resumes at.
        self.generator_states = []
        # The generator's slot: the value it yields.
        self.generator_slot = None
        # The generator's ENVELOPE: the object it hands back, whose entries
        # are the values it produces. The slot cannot serve: it lives in the
        # generator's own frame, and the driver has no way to name it.
        self.generator_envelope = None
        # Whether the body ends with a ``return`` of its own.
        self.has_return = False
        # The class body that was being lowered when this function started.
        # A function is a scope of its own, so the class body context stops
        # here and comes back when the function is finished.
        self.outer_class_body_owner = None
        # The scope slots the names this function BINDS live in: the names
        # that belong to a scope around this code (a ``global`` name, a
        # ``nonlocal`` name) or to a scope this code owns (the module's
        # own names, a class body's names, a name a nested function writes
        # by ``nonlocal``).
        self.own_slots = {}
        # The scope slots the names this function TOUCHES in a scope around
        # it live in.
        self.outer_slots = {}

    def new_temp(self, type_=None):
        """A fresh temporary."""
        self.temp_counter += 1
        return var_op("t_t%d" % self.temp_counter, type_, True)

    def new_label(self, prefix="L"):
        """A fresh label."""
        self.label_counter += 1
        return "%s%s%d" % (self.label_prefix, prefix, self.label_counter)

    def new_scope(self):
        """A fresh scope id: one step deeper than the scopes before it."""
        self.scope_counter += 1
        return self.scope_counter


class Translator:
    """The translator.

    One instance lowers one source file.
    """

    def __init__(self, module_name, language="PYTHON3", text=""):
        self.module_name = module_name or "<module>"
        self.language = language
        self.text = text
        self.state = None
        # The functions that the module's own code declared. They are lifted
        # out of the module's stream, because a function is a function.
        self.module_functions = []
        # The names the module's imports brought in.
        self.imported_modules = {}
        self.imported_names = {}
        # The classes and the functions the module declares.
        self.defined_classes = set()
        # The bases the module's classes declare, by the class that declares
        # them. A class that extends an exception is an exception class, and
        # only the bases say so.
        self.class_bases = {}
        self.defined_functions = {}
        # The methods the module's classes declare. They are kept apart
        # from the module's own functions: a method's receiver is not one
        # of its declared parameters.
        self.defined_methods = {}
        # The methods the module's classes declare, by the class that declares
        # them. The plain table above is keyed by the method's name alone,
        # which is enough to answer "how many parameters does this call
        # pass", but NOT enough to answer "what does this call return": two
        # classes may declare a method of the same name and return different
        # types, and the class that asked is the one that decides.
        self.class_methods = {}
        # The types the classes' own attributes carry, by the class that owns
        # the attribute and the attribute's name. A method's receiver is often
        # an ATTRIBUTE of the class -- ``self.session`` -- and the receiver's
        # type is what a call's owner is named after. The class body says
        # what the attribute is.
        self.attribute_types = {}
        # The class each class extends, by the extending class's identity. A
        # class that keeps its receiver in an attribute INHERITS that attribute
        # from the class it extends -- ``class UserService(BaseService)`` reads
        # ``self.session`` although ``BaseService`` is what declares it -- so
        # the lookup walks this chain.
        #
        # The table is keyed by the class's IDENTITY, not by its name: the
        # table above (``class_bases``) is keyed by the name and holds the
        # names of the bases, and the two answer different questions.
        self.class_base_identities = {}
        # The identity of each class, by the path of names that leads to it.
        # A base class is written by the name the source gives it, and this
        # table is what turns that name into the identity the attribute table
        # is keyed by.
        self.class_identities = {}
        # The function nodes that are methods, so that the receiver is not
        # counted twice in a method's arity.
        self.method_nodes = set()
        # What each function captures, by its AST node. A capture is a name
        # the function reads from the scope around it.
        self.function_captures = {}
        # The names each function's scope can see, by its AST node.
        self.function_scope = {}
        # The function each function is written inside, by its AST node.
        self.function_enclosing = {}
        # The function each class body is written inside, by its AST node.
        # A class body is not a function scope, but a ``nonlocal`` in it
        # names a variable of the function around it.
        self.class_enclosing = {}
        # The functions each function is written inside, by its AST node.
        self.function_ancestors = {}
        # The counter that names the lambdas of one module.
        self.lambda_counter = 0
        # The closures of the module, by the AST node they were written
        # as: the name of their own function, the values they capture and
        # how many arguments they take.
        self.lambda_by_node = {}
        # The type declarations the module's classes make. They are the
        # module's type surface; the response's `types` key carries them.
        self.type_declarations = []
        # The counter that names the closures of one module.
        self.closure_counter = 0
        # The declared parameter names, by the callee key. A keyword
        # argument binds by name, so the call site has to know what the
        # callee calls them.
        self.declared_parameter_names = {}
        # The scopes of the comprehensions being lowered. A comprehension
        # has a scope of its own, and its loop variable does not leak into
        # the scope around it.
        self.comp_scope_stack = []
        # The counter that names the comprehensions' own locals.
        self.comp_counter = 0
        # The class whose BODY is being lowered right now, by its class path.
        # A name written in a class body is an attribute of the class and not
        # a local of the stream that lowers the body, so the body has to say
        # which class it belongs to. It is None everywhere else.
        self.class_body_owner = None
        # The scope owners: the synthetic variables that stand for the
        # scopes. One per scope, so every access to that scope names the
        # same owner.
        self.scope_owners = {}
        # The owner names already taken, so two scopes whose identities
        # spell the same name do not share one.
        self.scope_owner_names = {}
        # The names a function binds to a value, by the function's AST node.
        self.function_values = {}
        # The names the module binds to a value. A name the module binds by
        # an ASSIGNMENT is a value the module holds; an import binds a
        # module object and a ``def`` binds a function object, and the TAC
        # holds neither as a variable.
        self.module_value_names = set()
        # The class scope names, by the class's path.
        self.class_value_names = {}
        # The path of the class a simple name refers to.
        self.class_paths = {}
        # The path that names a function, by the function's AST node.
        self.function_paths = {}
        # The scope slots the names a scope OWNS live in, by the scope's AST
        # node. The module's own node is the tree itself.
        self.own_slots = {}
        # The scope slots the names a scope TOUCHES in a scope around it live
        # in, by the scope's AST node.
        self.outer_slots = {}

    # ---- the module ------------------------------------------------------------------------

    def translate_module(self, tree):
        """The functions a module declares, in source order."""
        self.collect_bindings(tree)
        self.collect_scopes(tree)
        self.collect_scope_slots(tree)
        outer = self.state
        state = self.begin_function("<module>", self.module_name, None, synthetic=True)
        state.member_kind = MemberKind.MODULE
        state.shadowed_names = self.scope_shadowed_names(tree.body, module_scope=True)
        # The module's own names live in the MODULE's scope, so a function
        # that reads one finds the value the module gave it.
        state.own_slots = self.own_slots.get(tree, {})
        state.outer_slots = self.outer_slots.get(tree, {})
        self.guard(tree, lambda: self.lower_body(tree.body))
        functions = [self.finish_function(state)]
        self.state = outer
        functions.extend(self.module_functions)
        return functions

    def collect_bindings(self, tree):
        """Read the module's names before lowering it.

        The imports are what make a callee resolvable, and a callee that
        does not resolve is a callee signature that matches nothing -- a
        missing finding rather than a missing precision. So they are read
        first, over the whole module, including the ones inside a function.

        The walk knows each node's parent, because a function's place
        decides what it is: a function declared in a class body is a
        method, and a method's first parameter is the receiver.
        """
        self.walk_bindings(tree, None, "")

    def walk_bindings(self, node, parent, path):
        """Read one node's names, and then its children's.

        <p>`path` names the scope the node is written in: the names that
        lead to it, without the module. A class and a function both have
        one, and the scope a name lives in is decided by the path that
        leads to it -- two classes of the same name in two modules are two
        classes, and two classes of the same name under two paths are two
        classes as well.
        """
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname:
                    self.imported_modules[alias.asname] = alias.name
                else:
                    # `import a.b` binds the name `a`.
                    head = alias.name.split(".")[0]
                    self.imported_modules[head] = head
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if node.level:
                # A RELATIVE import: the dots say how far up the package
                # tree the module is, and the number of them is a fact
                # about the name.
                module = "." * node.level + module
            for alias in node.names:
                if alias.name == "*":
                    # A star import brings in names this translator cannot
                    # know. Nothing is bound, and the calls that use those
                    # names are reported as unresolved.
                    continue
                local = alias.asname or alias.name
                if module.endswith("."):
                    qualified = module + alias.name
                elif module:
                    qualified = "%s.%s" % (module, alias.name)
                else:
                    qualified = alias.name
                self.imported_names[local] = qualified
                # `from os import path` binds a MODULE path, and
                # `path.join(...)` is a call on it.
                self.imported_modules.setdefault(local, qualified)
        elif isinstance(node, ast.ClassDef):
            self.defined_classes.add(node.name)
            bases = [self.annotation_name(base) for base in node.bases or ()]
            self.class_bases.setdefault(node.name, [base for base in bases if base])
            path = "%s.%s" % (path, node.name) if path else node.name
            self.class_paths.setdefault(node.name, path)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            path = "%s.%s" % (path, node.name) if path else node.name
            self.function_paths[id(node)] = path
            if isinstance(parent, ast.ClassDef):
                # A method's first parameter is the receiver, so the method
                # is kept apart from the module's own functions.
                self.method_nodes.add(id(node))
                self.defined_methods.setdefault(node.name, node)
                self.class_methods.setdefault((parent.name, node.name), node)
            else:
                self.defined_functions.setdefault(node.name, node)
        for child in ast.iter_child_nodes(node):
            self.walk_bindings(child, node, path)

    # ---- scope ----------------------------------------------------------------------------

    def scope_shadowed_names(self, body, module_scope=False):
        """The names a scope binds that shadow a name from an outer scope.

        <p>Python decides the scope of a name when the function is compiled,
        not when a statement runs: a name a function assigns is local to that
        function for its WHOLE body, whatever the order of the statements is.
        So a local named after one of the module's own classes is that local
        everywhere in the function, and a call of that name is a call of a
        VALUE -- not a construction of the class.

        <p>The names a nested class binds are not shadows. A class is still a
        class, and a call of that name still constructs one.

        <p>A ``global`` or ``nonlocal`` statement says the name belongs to an
        outer scope, so it does not bind it here.
        """
        bound = set()
        outer = set()
        self.walk_scope_bindings(body, bound, outer, module_scope)
        return bound - outer

    def value_names(self, body, module_scope):
        """The names a scope binds to a value.

        <p>A name the scope binds by an ASSIGNMENT is a value the scope
        holds. An import binds a module object and a ``def`` binds a
        function object, and the TAC holds neither as a variable: the
        import's name is the receiver of a call, and the function's name
        is the callee's key. So only an assignment produces a name with a
        value in it -- and only such a name can be a SLOT, because a slot
        is where a value lives.
        """
        bound = set()
        outer = set()
        self.walk_scope_bindings(body, bound, outer, module_scope, values_only=True)
        return bound - outer

    def walk_scope_bindings(self, nodes, bound, outer, module_scope, values_only=False):
        """Collect the names one scope binds.

        ``bound`` receives the names the scope binds to a value that is not a
        class; ``outer`` receives the names a ``global`` or ``nonlocal``
        statement gives to an outer scope.

        <p>``values_only`` leaves out the names that are bound to something
        the TAC does not hold as a variable: an import's name and a
        function's name. What is left is the names that hold a VALUE.
        """
        for node in nodes:
            if isinstance(node, ast.ClassDef):
                # A class binds its name to a class, so it shadows nothing,
                # and its body is a scope of its own.
                continue
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                # A function binds its name to a function, and its body is a
                # scope of its own. At the module level the name is the
                # module's own declaration, which the module's names already
                # record.
                if not module_scope and not values_only:
                    bound.add(node.name)
                continue
            if isinstance(node, ast.Lambda):
                # A lambda binds nothing, and its body is a scope of its own.
                continue
            if isinstance(
                node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)
            ):
                # A comprehension has a scope of its own, so its target binds
                # nothing here. A walrus inside it binds the scope that
                # encloses the comprehension.
                self.collect_walrus_targets(node, bound)
                continue
            if isinstance(node, (ast.Global, ast.Nonlocal)):
                outer.update(node.names)
                continue
            if isinstance(node, ast.ExceptHandler):
                # `except E as name` binds the name.
                if node.name:
                    bound.add(node.name)
                continue
            if isinstance(node, (ast.MatchAs, ast.MatchStar)):
                # A capture pattern binds the name it captures.
                if node.name:
                    bound.add(node.name)
                continue
            if isinstance(node, ast.Import):
                # `import a.b` binds the name `a`.
                if not values_only:
                    for alias in node.names:
                        bound.add(alias.asname or alias.name.split(".")[0])
                continue
            if isinstance(node, ast.ImportFrom):
                if not values_only:
                    for alias in node.names:
                        bound.add(alias.asname or alias.name.split(".")[0])
                continue
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                bound.add(node.id)
                continue
            for child in ast.iter_child_nodes(node):
                self.walk_scope_bindings([child], bound, outer, False, values_only)

    # ---- the scopes of the functions ------------------------------------------------------

    def collect_scopes(self, tree):
        """Read every function's scope before anything is lowered.

        A function that is written inside another function reads names from
        the scope around it. Those names are FREE variables of the inner
        function: they are in neither its parameters nor its locals, and the
        engine has no way to carry the taint of a value into a function that
        has no parameter to carry it in. A sink inside such a body is not a
        finding the report cannot show -- it is never produced at all.

        So the free variables become the inner function's LEADING PARAMETERS,
        which is what the Go side car does for a closure. A parameter is a
        source, so the body is analysed with the captured value already
        tainted, and a finding inside it cannot be lost.

        The scopes are read FIRST, over the whole module, because a call can
        come BEFORE the definition it calls: the call has to know the
        callee's arity, and the arity of a closure counts its captures.
        """
        self.collect_scope(tree.body, None, set(), set())

    def collect_scope(self, body, enclosing, visible, ancestors):
        """Read the scopes of the functions written in one scope.

        `visible` is the set of names the scopes around this one bind. A
        free variable of a function is a capture only when one of those
        scopes binds it: a name the MODULE binds is a global, and a global
        is not a capture -- passing it as an argument would say something
        the program does not say.

        `ancestors` are the functions this one is written inside.
        """
        for statement in body:
            if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
                captures = sorted(self.free_variables(statement) & visible)
                self.function_captures[statement] = captures
                scope = self.bound_names(statement) | visible
                self.function_scope[statement] = scope
                self.function_enclosing[statement] = enclosing
                self.function_ancestors[statement] = set(ancestors)
                self.collect_scope(
                    statement.body, statement, scope, ancestors | {statement}
                )
            elif isinstance(statement, ast.ClassDef):
                # A class body is NOT a scope its methods can see: a method
                # reads the names of the function around it, not the
                # attributes of its class.
                self.class_enclosing[statement] = enclosing
                self.collect_scope(statement.body, enclosing, visible, ancestors)

    def bound_names(self, node):
        """The names a function's own scope binds."""
        bound = set()
        self.walk_scope_bindings(node.body, bound, set(), False)
        for parameter in self.parameters_of(node):
            bound.add(parameter.arg)
        bound.add(node.name)
        for statement in node.body:
            if isinstance(statement, ast.ClassDef):
                bound.add(statement.name)
        return bound

    def free_variables(self, node):
        """The names a function reads that it does not bind itself.

        Where such a name comes from -- the scope around the function, or
        the module -- is decided by the scope that has it, not here.
        """
        bound = self.bound_names(node)
        globals_ = set()
        self.collect_declared_globals(node.body, globals_)
        loaded = set()
        self.collect_loaded_names(node.body, loaded)
        return loaded - bound - globals_ - BUILTIN_NAMES

    def collect_loaded_names(self, nodes, out, bound_here=frozenset()):
        """The names a scope reads.

        A nested scope is a scope of its own: the names it reads are not
        the names this scope reads.

        A decorator and a class's BASES are NOT read here. They are
        evaluated where the thing they decorate is defined, and reading them
        as names of the scope AROUND made them free variables -- which were
        then promoted to the leading parameters of the enclosing function:
        a parameter is a source, so a decorator's name became a taint
        source the program never had.
        """
        for node in nodes:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                defaults = list(node.args.defaults)
                defaults.extend(d for d in node.args.kw_defaults if d is not None)
                self.collect_loaded_names(defaults, out, bound_here)
                continue
            if isinstance(node, ast.Lambda):
                defaults = list(node.args.defaults)
                defaults.extend(d for d in node.args.kw_defaults if d is not None)
                self.collect_loaded_names(defaults, out, bound_here)
                continue
            if isinstance(node, ast.ClassDef):
                continue
            if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
                # A comprehension has a scope of its own: its loop variables
                # are bound there, and everything else it reads comes from
                # the scope around it.
                inner = set(bound_here)
                for generator in node.generators:
                    self.collect_target_names(generator.target, inner)
                for child in ast.iter_child_nodes(node):
                    if isinstance(child, ast.comprehension):
                        self.collect_loaded_names([child.iter], out, bound_here)
                        self.collect_loaded_names(child.ifs, out, inner)
                        continue
                    self.collect_loaded_names([child], out, inner)
                continue
            if isinstance(node, ast.Name):
                if isinstance(node.ctx, ast.Load) and node.id not in bound_here:
                    out.add(node.id)
                continue
            for child in ast.iter_child_nodes(node):
                self.collect_loaded_names([child], out, bound_here)

    def collect_target_names(self, target, out):
        """The names a target binds."""
        if isinstance(target, ast.Name):
            out.add(target.id)
            return
        if isinstance(target, (ast.Tuple, ast.List)):
            for element in target.elts:
                self.collect_target_names(element, out)

    def collect_declared_globals(self, nodes, out):
        """The names a scope declares global.

        A ``nonlocal`` statement says the same thing about the scope
        AROUND this one, so it is read here too: a name that was not read
        was a free variable of the function, and a free variable that was
        promoted to a parameter is a source the program never had.
        """
        for node in nodes:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
                continue
            if isinstance(node, (ast.Global, ast.Nonlocal)):
                out.update(node.names)
                continue
            for child in ast.iter_child_nodes(node):
                self.collect_declared_globals([child], out)

    # ---- the scope slots ------------------------------------------------------------------

    def collect_scope_slots(self, tree):
        """Read the scopes that live across the functions.

        <p>A name belongs to exactly ONE scope, and the scope it belongs to
        decides where its value lives. Three kinds of scope outlive the code
        that writes into them:

        <ul>
          <li>the MODULE's scope -- the names the module binds;
          <li>a CLASS's scope -- the names a class body binds;
          <li>a FUNCTION's scope -- the names a nested function writes by
              ``nonlocal``.
        </ul>

        <p>The value of such a name is a SLOT: a named location in a scope.
        The TAC has no scope of its own, so a slot is a field access on a
        synthetic owner, and the engine's cross-function field tracker is the
        fact that carries a value from one function to another.

        <p>So the pass answers two questions for every scope: which names
        live in a slot it OWNS, and which names it touches in a slot AROUND
        it. The second one is the USE-DEF question: a name a scope does not
        bind is looked up in the scopes around it, and the scope that binds
        it is the scope the name's value lives in.
        """
        self.module_value_names = self.value_names(tree.body, module_scope=True)
        self.own_slots[tree] = {
            name: self.module_scope_identity() for name in self.module_value_names
        }
        self.outer_slots[tree] = {}
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.read_function_slots(node)
            elif isinstance(node, ast.Lambda):
                self.read_lambda_slots(node)
            elif isinstance(node, ast.ClassDef):
                class_path = self.class_paths.get(node.name)
                if class_path is None:
                    continue
                self.class_value_names[class_path] = self.value_names(
                    node.body, module_scope=False
                )
                self.read_class_slots(node, class_path)
        self.promote_cells(tree)
        self.prune_module_slots(tree)

    def prune_module_slots(self, tree):
        """A module-level name that no inner scope touches does not need a slot.

        <p>A slot is a named location in a scope, and it exists so that a value
        can be seen by the scopes AROUND the one that writes it: the module's own
        names live in the module's scope because a function of the module may
        read them as globals. A name no function reads is the module's own
        local variable, and nothing else can see it.

        <p>Reading such a name through the scope object turns every read into a
        FRESH TEMPORARY -- so a guard on the value and the use of the value are
        two variables, and the guard says nothing about the use. The value is
        then a local variable like any other, and the guard reaches it.

        <p>The names that stay are the ones an inner scope touches: a function
        that reads the name as a global, a class body that reads it, and a
        function that writes it by ``global``. Those are the reads and the
        writes the slot exists for.
        """
        module = self.own_slots.get(tree)
        if not module:
            return
        identity = self.module_scope_identity()
        shared = set()
        for node, outer in self.outer_slots.items():
            if node is tree:
                continue
            for name, owner in outer.items():
                if owner == identity:
                    shared.add(name)
        for name in list(module):
            if name not in shared:
                del module[name]

    def read_function_slots(self, node):
        """Read the slots one function's names live in.

        <p>A name the function binds is its own -- unless a ``global`` or a
        ``nonlocal`` statement gives it to a scope around it. A name the
        function does not bind is looked up in the scopes around it, and the
        scope that binds it is the scope the name's value lives in.

        <p>A name an enclosing function binds is a CAPTURE, and a capture is
        passed into the function as an argument -- so it needs no slot of its
        own here.
        """
        globals_, nonlocals_ = self.declared_scopes(node.body)
        locals_ = self.function_value_names(node)
        loaded = set()
        self.collect_loaded_names(node.body, loaded)
        outer = {}
        for name in globals_:
            outer[name] = self.module_scope_identity()
        for name in loaded - locals_ - globals_ - nonlocals_ - BUILTIN_NAMES:
            if name in self.module_value_names:
                outer[name] = self.module_scope_identity()
        self.own_slots[node] = {}
        self.outer_slots[node] = outer

    def read_lambda_slots(self, node):
        """Read the slots a lambda's names live in.

        <p>A lambda is a scope of its own, so the rules are the function's
        rules with nothing else in them.
        """
        globals_, nonlocals_ = self.declared_scopes([node.body])
        locals_ = set()
        for argument in node.args.args:
            locals_.add(argument.arg)
        loaded = set()
        self.collect_loaded_names([node.body], loaded)
        outer = {}
        for name in loaded - locals_ - globals_ - nonlocals_ - BUILTIN_NAMES:
            if name in self.module_value_names:
                outer[name] = self.module_scope_identity()
        self.own_slots[node] = {}
        self.outer_slots[node] = outer

    def read_class_slots(self, node, class_path):
        """Read the slots one class body's names live in.

        <p>A class body is a scope of its own: the names it binds are
        attributes of the class, and they live in the class's scope. The
        names it reads that it does not bind come from the scope around it.
        """
        own = {
            name: self.class_scope_identity(class_path)
            for name in self.class_value_names.get(class_path, ())
        }
        globals_, nonlocals_ = self.declared_scopes(node.body)
        loaded = set()
        self.collect_loaded_names(node.body, loaded)
        outer = {}
        for name in globals_:
            outer[name] = self.module_scope_identity()
        for name in loaded - set(own) - globals_ - nonlocals_ - BUILTIN_NAMES:
            if name in self.module_value_names:
                outer[name] = self.module_scope_identity()
        self.own_slots[node] = own
        self.outer_slots[node] = outer

    def promote_cells(self, tree):
        """Make the names a nested function writes by ``nonlocal`` into cells.

        <p>A ``nonlocal`` name belongs to the scope around the function, so
        the write lands there -- and the scope that binds the name has to
        hold it somewhere that write can reach. So the name becomes a SLOT
        of that scope: the scope writes it there, and the nested function
        writes it there too.
        """
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            _, nonlocals_ = self.declared_scopes(node.body)
            for name in nonlocals_:
                owner = self.enclosing_binder(node, name)
                if owner is None:
                    # A `nonlocal` with no scope around that binds the name
                    # is a syntax error in Python. The module's scope is the
                    # only thing left to say about where the name lives.
                    continue
                identity = self.function_scope_identity(owner)
                self.own_slots.setdefault(owner, {})[name] = identity
                self.outer_slots.setdefault(node, {})[name] = identity

    def declared_scopes(self, nodes):
        """The names a scope declares global and the names it declares nonlocal.

        <p>Only the scope's OWN declarations count: a nested function's
        ``global`` says something about that function, not about this one.
        """
        globals_ = set()
        nonlocals_ = set()
        for node in nodes:
            if isinstance(
                node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)
            ):
                continue
            if isinstance(node, ast.Global):
                globals_.update(node.names)
                continue
            if isinstance(node, ast.Nonlocal):
                nonlocals_.update(node.names)
                continue
            inner_globals, inner_nonlocals = self.declared_scopes(
                list(ast.iter_child_nodes(node))
            )
            globals_.update(inner_globals)
            nonlocals_.update(inner_nonlocals)
        return globals_, nonlocals_

    def enclosing_binder(self, node, name):
        """The function around this one that binds the name.

        <p>A ``nonlocal`` name belongs to the nearest enclosing FUNCTION that
        binds it. A class body is not a function scope, so a class body's
        ``nonlocal`` looks past the class to the function around it.
        """
        if isinstance(node, ast.ClassDef):
            enclosing = self.class_enclosing.get(node)
        else:
            enclosing = self.function_enclosing.get(node)
        while enclosing is not None:
            if name in self.function_value_names(enclosing):
                return enclosing
            enclosing = self.function_enclosing.get(enclosing)
        return None

    def function_value_names(self, node):
        """The names a function binds to a value."""
        cached = self.function_values.get(id(node))
        if cached is None:
            names = self.value_names(node.body, module_scope=False)
            for parameter in self.parameters_of(node):
                names.add(parameter.arg)
            self.function_values[id(node)] = names
            cached = names
        return cached

    def module_scope_identity(self):
        """The identity of the module's own scope."""
        return "module:%s" % self.module_name

    def class_scope_identity(self, class_path):
        """The identity of a class's scope."""
        return "class:%s" % self.class_identity(class_path)

    def function_scope_identity(self, node):
        """The identity of a function's scope."""
        path = self.function_paths.get(id(node)) or "<unknown>"
        return "function:%s.%s" % (self.module_name, path)

    def scope_owner(self, identity):
        """The synthetic variable that stands for a scope.

        <p>A slot is a field access on an owner, and the engine keys such an
        access on "<the owner's type>.<the field's name>". So the owner's
        TYPE carries the scope's identity, and that is what keeps two
        scopes two scopes: two modules with a name of the same name in them
        are two slots, and so are a module's scope and a class's.

        <p>The owner's NAME has to start with an uppercase letter: the engine
        records a field write at the class level only when the receiver looks
        like a class name, and a scope owner is exactly that -- the thing
        that owns the name.
        """
        owner = self.scope_owners.get(identity)
        if owner is None:
            base = "Scope_%s" % re.sub(r"[^A-Za-z0-9_]", "_", identity)
            name = base
            suffix = 1
            while name in self.scope_owner_names:
                suffix += 1
                name = "%s_%d" % (base, suffix)
            self.scope_owner_names[name] = identity
            owner = var_op(name, {"kind": Type.CLASS, "name": identity})
            self.scope_owners[identity] = owner
        return owner

    def write_slot(self, identity, name, value, node):
        """A write to a slot: a name that lives in a scope.

        <p>The write lands in the scope, so the value is there for every
        function that reads the name -- which is what a scope is for.
        """
        self.emit(
            {
                "kind": Kind.FIELDSTORE,
                "lhs1": self.scope_owner(identity),
                "fieldName": name,
                "dest": value,
                **self.position(node),
            }
        )

    def read_slot(self, identity, name, node):
        """A read of a slot: a name that lives in a scope.

        @return the operand the read produced
        """
        dest = self.state.new_temp(self.tac_type_of_variable(name))
        self.emit(
            {
                "kind": Kind.FIELDLOAD,
                "dest": dest,
                "lhs1": self.scope_owner(identity),
                "fieldName": name,
                **self.position(node),
            }
        )
        return dest

    def slot_of(self, name):
        """The scope a name lives in, when it lives in a scope and not here.

        <p>A name belongs to exactly ONE scope. This is the lookup that
        decides where the value of a name lives: the scope that BOUND it,
        and not the scope the code that touches it runs in.
        """
        if self.state is None:
            return None
        slot = self.state.outer_slots.get(name)
        if slot is not None:
            return slot
        return self.state.own_slots.get(name)

    def can_pass_captures(self, definition):
        """Whether the call being lowered can pass a closure's captures.

        The captures are the names the scope around the closure binds. A
        call inside that scope can pass them; a call outside it cannot,
        because they are not in scope there.
        """
        current = self.state.ast_node if self.state is not None else None
        if current is None:
            return False
        enclosing = self.function_enclosing.get(definition)
        if enclosing is None:
            return True
        if enclosing is current:
            return True
        return enclosing in self.function_ancestors.get(current, set())

    def lower_lambda(self, node):
        """Lower a lambda's body into a function of its own.

        The TAC has no nested function and no function value, so the body's
        instructions cannot live in the enclosing function's stream. The
        body becomes a function of its own, and the value the expression
        produces is the CLOSURE OBJECT -- a container that holds the
        captured values.

        The captured values are the LEADING PARAMETERS of that function,
        the way a nested ``def``'s captures are. Two reasons, and the
        second is the one that decides it:

        * The engine binds a call's user arguments to the callee's
          parameters (user argument N lands on parameter N). A capture
          that lives only in the closure OBJECT is never bound to
          anything, so the call could not hand the captured value over
          and the body would be analysed with the capture missing.
        * A parameter is a source, so the body is analysed with the
          captured value already tainted, and a finding inside it cannot
          be lost. The capture is read out of the object in the body
          instead, and the object is the receiver -- which the engine
          does not bind to the callee -- so that reading would come back
          clean, and the finding inside the closure would disappear.

        The consequence is the one the nested ``def`` already has: a
        capture that is CLEAN is still treated as a source inside the
        closure. That is an over-approximation, and the safe direction.
        """
        outer = self.state
        captures = self.lambda_captures(node)
        self.closure_counter += 1
        name = "closure$%d" % self.closure_counter
        owner = self.module_name
        # The signature is computed while the ENCLOSING scope is still the
        # current one: the types of the captured values are the enclosing
        # scope's types, and they are what the signature names.
        signature = self.lambda_signature(node, owner, captures, name)
        # A default value is evaluated where the lambda is WRITTEN, so it
        # belongs to the stream the lambda is written in.
        self.lower_default_values(node)
        state = self.begin_function(name, "", None)
        state.signature = signature
        state.ast_node = node
        state.scope_names = set(captures)
        state.shadowed_names = self.scope_shadowed_names([node.body])
        for parameter in self.parameters_of(node):
            state.shadowed_names.add(parameter.arg)
        state.own_slots = self.own_slots.get(node, {})
        state.outer_slots = self.outer_slots.get(node, {})
        for capture in captures:
            declared = outer.types.get(capture) if outer is not None else None
            if declared:
                state.types[capture] = declared
        try:
            # The captured values are the LEADING parameters, and the
            # declared ones follow them.
            for capture in captures:
                state.params.append(var_op(capture))
                state.parameters.append(
                    {
                        "name": capture,
                        "type": self.tac_type_of_variable(capture),
                        "optional": False,
                        "variadic": False,
                        "byRef": False,
                        "keywordOnly": False,
                        "defaultValue": None,
                    }
                )
            for parameter in self.parameters_of(node):
                state.params.append(var_op(parameter.arg))
                state.parameters.append(
                    {
                        "name": parameter.arg,
                        "type": self.tac_type_of_annotation(parameter.annotation),
                        "optional": False,
                        "variadic": parameter is node.args.vararg
                        or parameter is node.args.kwarg,
                        "byRef": False,
                        "keywordOnly": parameter in list(node.args.kwonlyargs),
                        "defaultValue": None,
                    }
                )
            # A default value is evaluated where the lambda is WRITTEN, so
            # the difference that is left is reported here, on the closure
            # the default belongs to.
            self.report_non_constant_defaults(node)
            value = self.lower_expression(node.body)
            self.emit({"kind": Kind.RETURN, "lhs1": value, **self.position(node)})
        finally:
            self.state = outer
        closure = self.finish_function(state)
        self.module_functions.append(closure)

        # The closure object: a container that holds the captured values.
        object_var = self.state.new_temp({"kind": Type.ARRAY, "component": {"kind": Type.UNKNOWN}})
        self.emit({"kind": Kind.NEWARRAY, "dest": object_var, **self.position(node)})
        for capture in captures:
            self.emit(
                {
                    "kind": Kind.ARRAYSTORE,
                    "lhs1": object_var,
                    "lhs2": const_op(Const.STRING, capture),
                    "dest": var_op(capture, self.tac_type_of_variable(capture)),
                    **self.position(node),
                }
            )
        self.lambda_by_node[node] = {
            "name": name,
            "captures": captures,
            "arity": len(captures) + len(self.parameters_of(node)),
            "object": object_var,
        }
        return object_var

    def lambda_captures(self, node):
        """The names a lambda reads from the scope around it.

        A lambda is a scope of its own, so the names it reads are free
        variables of it -- unless the scope around it binds them. A name
        the MODULE binds is a global, and a global is not a capture:
        passing it as an argument would say something the program does
        not say.
        """
        bound = set()
        for parameter in self.parameters_of(node):
            bound.add(parameter.arg)
        globals_ = set()
        self.collect_declared_globals([node.body], globals_)
        loaded = set()
        self.collect_loaded_names([node.body], loaded)
        free = loaded - bound - globals_ - BUILTIN_NAMES
        visible = self.state.scope_names if self.state is not None else set()
        return sorted(free & visible)

    def lambda_signature(self, node, owner, captures, name):
        """The signature of a lambda's own function: ``owner.name(types):any``.

        The captured values come FIRST: they are the leading parameters of
        the function, so the signature counts them.
        """
        types = []
        for capture in captures:
            types.append(self.state.types.get(capture) or "any")
        for parameter in self.parameters_of(node):
            types.append(self.annotation_name(parameter.annotation) or "any")
        return "%s.%s(%s):any" % (owner, name, ",".join(types))

    def collect_walrus_targets(self, node, bound):
        """The names a walrus binds in the scope that encloses it.

        A walrus inside a comprehension binds the scope that ENCLOSES the
        comprehension, and not the comprehension's own scope.
        """
        for child in ast.walk(node):
            if isinstance(child, ast.NamedExpr) and isinstance(child.target, ast.Name):
                bound.add(child.target.id)

    # ---- functions ------------------------------------------------------------------------

    def begin_function(self, name, signature, enclosing_class, synthetic=False):
        """Start a function's lowering."""
        state = FunctionState(name, signature, enclosing_class, synthetic)
        # A function is a scope of its own: a name written inside it is that
        # function's own, even when the function is written inside a class
        # body. So the class body context stops here, and comes back when
        # the function is finished.
        state.outer_class_body_owner = self.class_body_owner
        self.class_body_owner = None
        self.state = state
        if enclosing_class:
            state.types["self"] = enclosing_class
        return state

    def finish_function(self, state):
        """Finish a function's lowering and produce its wire form."""
        for entry in state.problem_counts.values():
            if entry["count"] > 1:
                entry["problem"]["message"] = "%s (%d occurrences)" % (
                    entry["problem"]["message"],
                    entry["count"],
                )
        # A jump to a label that comes LATER in the stream could not say
        # what the label was when it was emitted, because the label did not
        # exist yet. It is filled in now that every label has been seen.
        for instruction in state.instructions:
            ref = instruction.get("labelRef")
            if not ref or not ref.get("name"):
                continue
            kind = state.label_kinds.get(ref["name"])
            if kind:
                ref["kind"] = kind
            scope_id = state.label_scopes.get(ref["name"])
            if scope_id is not None:
                ref["scopeId"] = scope_id
        problems = state.problems
        # The class body context comes back: the function that was lowered
        # between the two class bodies is a scope of its own, and the class
        # body around it did not stop being a class body.
        self.class_body_owner = state.outer_class_body_owner
        return {
            "name": state.name,
            "signature": state.signature,
            # The type this function returns. The engine cannot learn it from
            # the body -- a return value's type is a property of the
            # declaration, and the body only says what was returned -- so
            # without this field the return type of every function in the
            # program was unknown to the analysis.
            "returnType": self.tac_type_of_name(return_type_of_signature(state.signature)),
            # The value domain of what this function returns.
            "domain": self.tac_type_of_name(return_type_of_signature(state.signature)).get(
                "domain"
            ),
            "enclosingClass": state.enclosing_class,
            # The precision is DERIVED from the drops, not from whether the
            # function has a problem: a construct whose semantics were lost
            # is a different thing from one whose shape was lost.
            "precision": precision_of(state.drops),
            "synthetic": state.synthetic,
            # What this function IS inside its owner.
            "memberKind": state.member_kind,
            "params": state.params,
            "locals": state.locals,
            "instructions": state.instructions,
            "problems": problems,
            # What this translator could not lower, and what that cost.
            "drops": state.drops,
            # The declared parameters, with the facts a positional list of
            # variables cannot carry.
            "parameters": state.parameters,
            # The exception regions this function contains.
            "tryRegions": state.try_regions,
            # The branch regions: the match dispatches.
            "branchRegions": state.branch_regions,
            # The names this function binds in a scope that is not its own.
            "scopeBindings": state.scope_bindings,
            # The annotations: the five channels the IR has.
            "classAnnotations": state.class_annotations,
            "methodAnnotations": state.method_annotations,
            "fieldAnnotations": state.field_annotations,
            "paramAnnotations": state.param_annotations,
            "annotationValues": state.annotation_values,
            # The places a suspended execution of this function may continue
            # from: one per ``yield``. The IR reads them as the function's
            # RESUME POINTS, so the key is the IR's name for them.
            "resumePoints": state.generator_states,
        }

    def lower_function(self, node, enclosing_class):
        """Lower one function into its own stream."""
        if enclosing_class and node.name == "__init__":
            return self.lower_constructor(node, enclosing_class)
        outer = self.state
        owner = enclosing_class if enclosing_class else self.module_name
        # The values the function captures are its LEADING PARAMETERS. A
        # parameter is a source, so the body is analysed with the captured
        # value already tainted, and a finding inside it cannot be lost.
        captures = self.function_captures.get(node, [])
        # The annotations are evaluated where the declaration is written,
        # so they belong to the stream the declaration is in and not to the
        # function's own. So do the default values.
        self.lower_annotations(node)
        self.lower_default_values(node)
        state = self.begin_function(
            node.name, self.function_signature(node, owner, captures), enclosing_class
        )
        state.ast_node = node
        state.scope_names = self.function_scope.get(node, set())
        state.shadowed_names = self.scope_shadowed_names(node.body)
        for parameter in self.parameters_of(node):
            state.shadowed_names.add(parameter.arg)
        if self.receiver_kind(node) == "class":
            # A CLASS METHOD's first parameter IS the class: a call on the
            # class, and the receiver slot holds the class
            # object and not an instance.
            declared = self.parameters_of(node)
            if declared:
                state.class_receiver = declared[0].arg
        # The names this function binds live in its own scope, and the names
        # it touches in a scope around it live there.
        state.own_slots = self.own_slots.get(node, {})
        state.outer_slots = self.outer_slots.get(node, {})
        for name in captures:
            declared = outer.types.get(name) if outer is not None else None
            if declared:
                state.types[name] = declared
        self.annotate(state, node, "method")
        try:
            self.lower_parameters(node, captures)
            self.report_non_constant_defaults(node)
            self.lower_body(node.body)
            # A generator hands back the envelope that carries what it
            # produces: the driver reads the values out of it through the
            # iteration protocol.
            self.emit_generator_envelope_return(node)
        finally:
            self.state = outer
        return self.finish_function(state)

    def lower_constructor(self, node, enclosing_class):
        """Lower a constructor.

        A construction names the constructor it calls as ``<Class>.<init>/n``,
        so the constructor has to be lowered under that name: a constructor
        that keeps its Python name (``__init__``) is never reached by the
        construction that calls it, and its body's findings are lost.
        """
        outer = self.state
        self.lower_annotations(node)
        self.lower_default_values(node)
        state = self.begin_function(
            "<init>",
            self.function_signature(node, enclosing_class, (), name="<init>"),
            enclosing_class,
        )
        state.member_kind = MemberKind.CONSTRUCTOR
        state.ast_node = node
        state.scope_names = self.function_scope.get(node, set())
        state.shadowed_names = self.scope_shadowed_names(node.body)
        for parameter in self.parameters_of(node):
            state.shadowed_names.add(parameter.arg)
        state.own_slots = self.own_slots.get(node, {})
        state.outer_slots = self.outer_slots.get(node, {})
        self.annotate(state, node, "method")
        try:
            self.lower_parameters(node)
            self.report_non_constant_defaults(node)
            self.lower_body(node.body)
        finally:
            self.state = outer
        return self.finish_function(state)

    def lower_annotations(self, node):
        """The annotation expressions a declaration evaluates.

        An annotation is EVALUATED when the declaration runs, unless the
        module turned the evaluation off. So a call inside an annotation is
        a call the program makes, and it has to be in the TAC.

        They are lowered into the stream the declaration is written in --
        the one the ``def`` statement itself lives in -- because that is
        where Python evaluates them.
        """
        for parameter in self.parameters_of(node):
            if parameter.annotation is not None:
                self.lower_expression(parameter.annotation)
        returns = getattr(node, "returns", None)
        if returns is not None:
            self.lower_expression(returns)

    def lower_parameters(self, node, captures=()):
        """Declare the parameters, in declaration order.

        The captured names come FIRST: they are the leading parameters of a
        closure, and a parameter is a source, so the body of the closure is
        analysed with the captured value already tainted.

        Each parameter also carries the facts its declaration states: whether
        it is keyword-only, whether it is variadic, and whether it has a
        default. Those facts decide how a call binds its arguments.
        """
        for name in captures:
            self.state.params.append(var_op(name, self.tac_type_of_variable(name)))
        args = node.args
        positional = list(args.posonlyargs) + list(args.args)
        keyword_only = list(args.kwonlyargs)
        defaulted = set(
            id(parameter)
            for parameter in positional[len(positional) - len(list(args.defaults)) :]
        )
        for parameter in self.parameters_of(node):
            name = parameter.arg
            operand = var_op(name, self.tac_type_of_annotation(parameter.annotation))
            self.state.params.append(operand)
            annotation = self.annotation_name(parameter.annotation)
            if annotation:
                self.state.types[name] = annotation
            variadic = parameter is args.vararg or parameter is args.kwarg
            self.state.parameters.append(
                {
                    "name": name,
                    "type": self.tac_type_of_annotation(parameter.annotation),
                    "optional": id(parameter) in defaulted
                    or parameter in keyword_only
                    or variadic,
                    "variadic": variadic,
                    "byRef": False,
                    "keywordOnly": parameter in keyword_only,
                    "defaultValue": None,
                }
            )
            self.annotate_parameter(parameter)

    def annotate_parameter(self, parameter):
        """Record the annotation ONE parameter carries."""
        annotation = parameter.annotation
        if annotation is None:
            return
        name = self.annotation_name(annotation)
        if name:
            self.state.param_annotations.append(name)

    def parameters_of(self, node):
        """A function's parameters, in declaration order.

        Every count of parameters goes through here, so that the count a
        call carries and the count the signature shows are the same count.
        """
        args = node.args
        out = list(args.posonlyargs) + list(args.args)
        if args.vararg is not None:
            out.append(args.vararg)
        out.extend(args.kwonlyargs)
        if args.kwarg is not None:
            out.append(args.kwarg)
        return out

    def default_pairs(self, node):
        """The parameters that have a default, with their default values.

        A positional default belongs to the LAST positional parameters, and
        a keyword-only parameter has a default of its own.
        """
        args = node.args
        positional = list(args.posonlyargs) + list(args.args)
        defaults = list(args.defaults)
        pairs = list(
            zip(positional[len(positional) - len(defaults) :], defaults)
        )
        pairs.extend(zip(args.kwonlyargs, args.kw_defaults))
        return pairs

    def lower_default_values(self, node):
        """The default values a declaration evaluates.

        A default is evaluated where the declaration is WRITTEN, and it is
        evaluated ONCE -- not at every call. So the expression belongs to
        the stream the declaration is in, and it is lowered there: that is
        where the names it reads are defined, and a sink inside it carries
        the taint of the values it reads.
        """
        for parameter, default in self.default_pairs(node):
            if default is None:
                continue
            if isinstance(default, ast.Constant):
                continue
            self.lower_expression(default)

    def report_non_constant_defaults(self, node):
        """Report a default value that is not a constant.

        The value is evaluated once, where the declaration is written, and
        the TAC has no place to keep it: at a call that leaves the argument
        out, the parameter's value is unknown.
        """
        for parameter, default in self.default_pairs(node):
            if default is None:
                continue
            if isinstance(default, ast.Constant):
                continue
            self.report(
                Problem.SOURCE_LOWERED,
                default,
                "a default value is evaluated once, where the declaration is written, and it is "
                "not bound to the parameter at a call that leaves the argument out",
                DropImpact.VALUE,
            )

    def function_signature(self, node, owner, captures=(), name=None):
        """The signature string: ``owner.name(ParamTypes):Return``."""
        types = []
        for capture in captures:
            types.append(self.state.types.get(capture) or "any")
        parameters = self.parameters_of(node)
        if self.has_receiver(node) and parameters:
            # The receiver is not an ARGUMENT.
            #
            # A call writes the receiver in the receiver slot and counts the
            # arguments, so the key the call site writes counts one parameter
            # fewer than the declaration lists. The two ends of a lookup have
            # to agree on that count: the summary is written under the
            # DECLARATION's key and read under the CALL SITE's, and a count
            # that differs by one is a lookup that finds nothing at all.
            #
            # That is not a theoretical difference. Python writes the receiver
            # as the first parameter (``def run(self)``), and every other
            # front end's declaration leaves it out -- Java's ``this`` is not
            # a parameter, and neither is TypeScript's. So the Python
            # declaration was the only one that counted one more parameter
            # than the call it is called from, and a method's summary was
            # therefore never found: what a method returned never reached the
            # caller.
            parameters = parameters[1:]
        for parameter in parameters:
            types.append(self.annotation_name(parameter.annotation) or "any")
        return "%s.%s(%s):%s" % (
            owner,
            name or node.name,
            ",".join(types),
            self.annotation_name(node.returns) or "any",
        )

    def lower_class_bases(self, node):
        """The expressions a class declaration evaluates.

        The bases and the keywords are evaluated when the class is
        created, so a call inside one of them is a call the program makes.

        They are lowered into the stream the declaration is written in --
        the one the ``class`` statement itself lives in -- because that is
        where Python evaluates them, before the class body runs.
        """
        for base in node.bases or ():
            self.lower_expression(base)
        for keyword in node.keywords or ():
            self.lower_expression(keyword.value)

    def lower_class(self, node, outer_class=None):
        """The methods of a class, and the class's own body.

        The class body runs when the class is created, so it is a function
        of its own: a synthetic one, named ``<clinit>``. It is NOT the
        constructor -- the constructor is the method named ``__init__``, and
        it is lowered as ``<init>`` so that a construction can reach it.

        The class's BASES, its DECORATORS and its KEYWORDS are read here:
        they are facts about the class, and a rule that names a base class
        or a decorator has to be able to find them.

        <p>The class's IDENTITY is the module it lives in PLUS the path of
        names that leads to it. A simple name is a spelling, not an
        identity: two modules that each declare a class called ``Holder`` are
        two classes, and their members are two members. The Java front end
        states the same thing the same way -- a class's identity is its
        qualified name -- so the engine can keep two same-named classes
        apart on every language.

        <p>The CALL key still spells the class the way the source spells it
        (the class path, without the module), because the sink catalogue and
        the call graph match owners by that name.
        """
        functions = []
        class_name = node.name
        class_path = "%s.%s" % (outer_class, class_name) if outer_class else class_name
        identity = self.class_identity(class_path)
        self.class_identities[class_path] = identity
        # The class this one extends. Python resolves a base class when the
        # class statement runs, so the base is always already lowered -- and
        # its attributes are already in the table the chain walk reads.
        base_identity = self.base_identity_of(node, outer_class)
        if base_identity:
            self.class_base_identities[identity] = base_identity
        outer = self.state
        # The bases are evaluated where the class statement is written, and
        # before the class body runs.
        self.lower_class_bases(node)
        state = self.begin_function(
            "<clinit>",
            "%s.<clinit>():any" % identity,
            identity,
            synthetic=True,
        )
        state.member_kind = MemberKind.FIELD_INITIALIZER
        state.shadowed_names = self.scope_shadowed_names(node.body)
        state.super_type = self.super_type_of(node)
        self.annotate(state, node, "class")
        # The class's own attributes are read before its methods are lowered:
        # a method's receiver is often one of them.
        self.collect_attribute_types(node, identity)
        # The body of a class is a scope of its own, and a name written in
        # it is an attribute of the class. So the body says which class it
        # belongs to, and a name written in it goes to that class.
        self.class_body_owner = class_path
        # The names the class body binds are attributes of the class, so
        # they live in the CLASS's scope: a method that reads one finds
        # the value the body gave it.
        state.own_slots = self.own_slots.get(node, {})
        state.outer_slots = self.outer_slots.get(node, {})
        try:
            # The class's own decorators run when the class is created, so
            # they belong to the class body's own stream.
            self.lower_decorators(node.decorator_list, class_name, node)
            self.guard(node, lambda: self.lower_class_body(node, functions, class_path))
            if self.is_dataclass(node) and not self.declares_init(node):
                # A dataclass gets a constructor from the decorator when it
                # does not write one itself. Without it the construction
                # reaches no body at all, and nothing the caller passes
                # reaches the instance.
                functions.append(self.lower_synthetic_constructor(node, identity))
        finally:
            self.state = outer
        functions.insert(0, self.finish_function(state))
        self.record_type_declaration(node, identity, class_name, state.super_type)
        return functions

    def class_identity(self, class_path):
        """The class's identity: the module it lives in plus its class path.

        <p>This is what the function table and the member index key on, so
        two classes of the same name in two modules stay two classes.

        @param class_path the names that lead to the class, without the module
        @return the identity, or None when there is no class
        """
        if not class_path:
            return None
        return "%s.%s" % (self.module_name, class_path)

    def class_path_of(self, identity):
        """The class path of an identity: the names without the module.

        <p>The CALL key spells the class the way the source spells it, so
        this is what a call key's owner is. The identity carries the module
        in front; the call key must not, because the call graph and the sink
        catalogue match owners by the simple name.

        @param identity the class's identity
        @return the class path, or the identity when it carries no module
        """
        if not identity:
            return identity
        prefix = "%s." % self.module_name
        if identity.startswith(prefix):
            return identity[len(prefix) :]
        return identity

    def is_dataclass(self, node):
        """Whether a class is a dataclass.

        A dataclass is a class the ``dataclass`` decorator was applied to:
        that decorator is what gives it the constructor it does not write.
        """
        for decorator in node.decorator_list or ():
            name = self.decorator_name(decorator)
            if name in ("dataclass", "dataclasses.dataclass"):
                return True
        return False

    def declares_init(self, node):
        """Whether a class body declares its own constructor."""
        for statement in node.body:
            if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if statement.name == "__init__":
                    return True
        return False

    def dataclass_fields(self, node):
        """The fields a dataclass declares: their names and their defaults.

        The fields are the class body's ANNOTATED assignments, in declaration
        order: that is the order the generated constructor takes them in. An
        assignment without an annotation is not a field -- a dataclass only
        takes the annotated ones.
        """
        fields = []
        for statement in node.body:
            if not isinstance(statement, ast.AnnAssign):
                continue
            if not isinstance(statement.target, ast.Name):
                continue
            fields.append((statement.target.id, statement.annotation, statement.value))
        return fields

    def lower_synthetic_constructor(self, node, class_name):
        """The constructor a dataclass gets and does not write.

        It takes the fields as parameters and writes them into the instance,
        which is what the decorator generates. The default of a field is
        only passed on when it is a CONSTANT: a default that is computed is
        evaluated when the class is created and not when the instance is, so
        passing it on would evaluate it twice.
        """
        fields = self.dataclass_fields(node)
        arguments = [ast.arg(arg="self")]
        defaults = []
        body = []
        for name, annotation, default in fields:
            arguments.append(ast.arg(arg=name, annotation=annotation))
            if default is not None and isinstance(default, ast.Constant):
                defaults.append(default)
            elif default is not None:
                self.emit_drop(
                    "decl.dataclass.default",
                    "the default of the field %s is computed, and it is evaluated when the class "
                    "is created and not when the instance is, so the generated constructor takes "
                    "the field as a required argument" % name,
                    DropImpact.VALUE,
                    node,
                )
            body.append(
                ast.Assign(
                    targets=[
                        ast.Attribute(
                            value=ast.Name(id="self", ctx=ast.Load()),
                            attr=name,
                            ctx=ast.Store(),
                        )
                    ],
                    value=ast.Name(id=name, ctx=ast.Load()),
                    lineno=getattr(node, "lineno", 1),
                    col_offset=getattr(node, "col_offset", 0),
                )
            )
        synthetic = ast.FunctionDef(
            name="__init__",
            args=ast.arguments(
                posonlyargs=[],
                args=arguments,
                vararg=None,
                kwonlyargs=[],
                kw_defaults=[],
                kwarg=None,
                defaults=defaults,
            ),
            body=body or [ast.Pass()],
            decorator_list=[],
            returns=None,
            type_comment=None,
            lineno=getattr(node, "lineno", 1),
            col_offset=getattr(node, "col_offset", 0),
        )
        ast.fix_missing_locations(synthetic)
        return self.lower_constructor(synthetic, class_name)

    def super_type_of(self, node):
        """The class a class extends, or None."""
        for base in node.bases or ():
            name = self.annotation_name(base)
            if name:
                return name
        return None

    def record_type_declaration(self, node, identity, simple_name, super_type):
        """Record what a class declares about itself.

        The declaration is the module's TYPE surface: what the classes are,
        what they extend, what they declare. It is not the instruction
        stream, and the two are separate.
        """
        interfaces = []
        bases = list(node.bases or ())
        for base in bases[1:]:
            name = self.annotation_name(base)
            if name:
                interfaces.append(name)
        metaclass = None
        for keyword in node.keywords or ():
            if keyword.arg == "metaclass":
                metaclass = self.annotation_name(keyword.value)
        annotations = []
        for decorator in node.decorator_list or ():
            name = self.decorator_name(decorator)
            if name:
                annotations.append(name)
        type_parameters = []
        for parameter in getattr(node, "type_params", None) or ():
            name = getattr(parameter, "name", None)
            if name:
                type_parameters.append(name)
        self.type_declarations.append(
            {
                "fqn": identity,
                "simpleName": simple_name,
                "superType": super_type,
                "interfaces": interfaces,
                "annotations": annotations,
                "fields": [],
                "fieldAnnotations": [],
                "members": [],
                "traits": [],
                "modifiers": [],
                "metaclass": metaclass,
                "isInterface": False,
                "isAbstract": False,
                "isEnum": any(self.annotation_name(b) in ("Enum", "IntEnum", "StrEnum") for b in bases),
                "isRecord": any(self.annotation_name(b) == "NamedTuple" for b in bases),
                "isSynthetic": False,
                "typeParameters": type_parameters,
            }
        )

    def lower_class_body(self, node, functions, class_path):
        """Lower the class body: its attributes, and its methods.

        A method's decorators run in the class body's scope, so they are
        emitted into the class body's own stream.

        The statements that are MEMBERS are handled here: a method, a nested
        class, and a class attribute. Every other statement is delegated to
        the statement lowering, so that a class body can hold an ``if``, a
        ``try``, a ``for``, a ``with`` or a ``match`` -- and so that a
        statement this translator does not know about is a statement it says
        it does not know about.
        """
        for statement in node.body:
            if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
                functions.append(
                    self.lower_function_declaration(
                        statement, self.class_identity(class_path)
                    )
                )
            elif isinstance(statement, ast.ClassDef):
                functions.extend(self.lower_class(statement, class_path))
            elif isinstance(statement, ast.AnnAssign):
                # A class attribute with an annotation: ``x: int = 3``.
                self.lower_class_attribute(statement)
            elif isinstance(statement, ast.Assign):
                # A class attribute: the receiver is the CLASS object, not
                # the instance.
                self.lower_class_attribute(statement)
            elif isinstance(statement, (ast.Import, ast.ImportFrom)):
                pass
            elif isinstance(statement, (ast.Pass, ast.Expr, ast.Return)):
                self.lower_statement(statement)
            else:
                # A class body is a BLOCK, and a block holds the statements
                # the language has. So the statement is lowered the way every
                # other statement is lowered, and the class body's own scope
                # -- the class it belongs to -- is what makes the difference:
                # a name written in here is an attribute of the class.
                #
                # The guard is per statement: one statement this translator
                # cannot lower must not take the rest of the class body with
                # it.
                self.guard(statement, lambda s=statement: self.lower_statement(s))

    def lower_class_attribute(self, statement):
        """A class attribute: a member of the CLASS, not of an instance.

        The name lives in the CLASS's scope, so the write lands there: a
        method that reads the attribute finds the value the body wrote. A
        name a ``global`` statement gives to the module is the MODULE's
        name, and it lands there instead.
        """
        targets = statement.targets if isinstance(statement, ast.Assign) else [statement.target]
        value = None
        if isinstance(statement, ast.Assign):
            value = self.lower_expression(statement.value)
        elif statement.value is not None:
            value = self.lower_expression(statement.value)
        for target in targets:
            if isinstance(target, ast.Name):
                self.lower_write(target, value, statement)
                if isinstance(statement, ast.AnnAssign):
                    annotation = self.annotation_name(statement.annotation)
                    if annotation:
                        self.state.types[target.id] = annotation
            else:
                self.lower_write(target, value, statement)
        if isinstance(statement, ast.AnnAssign) and statement.annotation is not None:
            # The annotation is evaluated when the class body runs.
            self.lower_expression(statement.annotation)

    def class_object_of(self, qualified):
        """The class object of a class: the synthetic variable that holds
        it.

        A class attribute and a class constant belong to the CLASS, so
        their receiver is the class object.
        """
        name = "t_cls_%s" % (qualified or "unknown").replace(".", "_")
        variable = var_op(name, {"kind": Type.CLASS, "name": qualified or "object"})
        self.declare_local(variable)
        return variable

    # ---- statements -----------------------------------------------------------------------

    def lower_body(self, body):
        """Lower a list of statements."""
        for statement in body:
            self.guard(statement, lambda s=statement: self.lower_statement(s))

    def lower_statement(self, node):
        """Lower one statement."""
        if isinstance(node, ast.Expr):
            self.lower_expression(node.value)
            return
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            # A method written inside a class body is a member of THAT
            # class, even when the statement that holds it is an ``if``.
            enclosing = (
                self.class_identity(self.class_body_owner)
                if self.class_body_owner
                else None
            )
            self.module_functions.append(self.lower_function_declaration(node, enclosing))
            return
        if isinstance(node, ast.ClassDef):
            # A class written inside a class body is nested in that class.
            self.module_functions.extend(self.lower_class(node, self.class_body_owner))
            return
        if isinstance(node, ast.Assign):
            self.lower_assign(node)
            return
        if isinstance(node, ast.AnnAssign):
            self.lower_ann_assign(node)
            return
        if isinstance(node, ast.AugAssign):
            self.lower_aug_assign(node)
            return
        if isinstance(node, ast.Return):
            value = self.lower_expression(node.value) if node.value else None
            self.lower_return(value, node)
            return
        if isinstance(node, ast.Raise):
            if node.cause:
                self.lower_expression(node.cause)
            value = self.lower_expression(node.exc) if node.exc else None
            self.emit(
                {
                    "kind": Kind.THROW,
                    "lhs1": value,
                    "ctorType": self.thrown_type_of(node.exc),
                    **self.position(node),
                }
            )
            return
        if isinstance(node, ast.If):
            self.lower_if(node)
            return
        if isinstance(node, (ast.While,)):
            self.lower_while(node)
            return
        if isinstance(node, (ast.For, ast.AsyncFor)):
            self.lower_for(node)
            return
        if isinstance(node, ast.Break):
            self.lower_break(node)
            return
        if isinstance(node, ast.Continue):
            self.lower_continue(node)
            return
        if isinstance(node, (ast.With, ast.AsyncWith)):
            self.lower_with(node)
            return
        if isinstance(node, ast.Try):
            self.lower_try(node)
            return
        if isinstance(node, ast.Assert):
            self.lower_expression(node.test)
            if node.msg:
                self.lower_expression(node.msg)
            return
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            # An import binds a name; the names were read before the module
            # was lowered. Nothing is emitted for it.
            return
        if isinstance(node, ast.Global):
            # The names belong to the MODULE's scope, not to this one.
            for name in node.names:
                self.state.scope_bindings.append(
                    {"name": name, "kind": ScopeKind.GLOBAL, "byRef": False}
                )
            return
        if isinstance(node, ast.Nonlocal):
            # The names belong to the scope AROUND this one.
            for name in node.names:
                self.state.scope_bindings.append(
                    {"name": name, "kind": ScopeKind.CAPTURED, "byRef": False}
                )
            return
        if isinstance(node, ast.Pass):
            return
        if isinstance(node, ast.Delete):
            self.lower_delete(node)
            return
        if isinstance(node, ast.Match):
            self.lower_match(node)
            return
        type_alias = getattr(ast, "TypeAlias", None)
        if type_alias is not None and isinstance(node, type_alias):
            # A type alias has no run-time behaviour of its own: it is a
            # name for a type, and the name is what the module declares.
            name = self.alias_name(node)
            if name:
                self.state.scope_bindings.append(
                    {"name": name, "kind": ScopeKind.DECLARE, "byRef": False}
                )
            self.emit_drop(
                "type.alias",
                "a type alias has no run-time behaviour, so only its name is recorded",
                DropImpact.TYPE,
                node,
            )
            return
        try_star = getattr(ast, "TryStar", None)
        if try_star is not None and isinstance(node, try_star):
            # `except*` handles EXCEPTIONS GROUPS, and the TAC has no
            # counterpart for a group. The body is lowered all the same.
            self.lower_try(node)
            self.emit_drop(
                "exc.handler.group",
                "an except* handler catches an exception GROUP, and the TAC's catch handler "
                "catches one exception",
                DropImpact.STRUCTURE,
                node,
            )
            return
        self.report(Problem.UNHANDLED_NODE, node, "this statement has no TAC lowering")

    def lower_return(self, value, node):
        """A return.

        A return inside a ``try`` that has a ``finally`` does not leave the
        function straight away: Python runs the ``finally`` first. So the
        value is put aside, the finally is run, and the function returns
        afterwards.
        """
        pending = self.state.finally_stack[-1] if self.state.finally_stack else None
        # The body says what it hands back on its own, so a generator does not
        # also hand back its envelope: two answers to one question would leave
        # the caller with neither.
        self.state.has_return = True
        if pending is None:
            self.emit({"kind": Kind.RETURN, "lhs1": value, **self.position(node)})
            return
        self.emit(
            {"kind": Kind.MOVE, "dest": pending["return_value"], "lhs1": value, **self.position(node)}
        )
        self.emit(
            {
                "kind": Kind.MOVE,
                "dest": pending["return_flag"],
                "lhs1": const_op(Const.INT, "1"),
                **self.position(node),
            }
        )
        self.emit_jump(pending["label"], node)

    def alias_name(self, node):
        """The name a type alias binds."""
        name = getattr(node, "name", None)
        if isinstance(name, ast.Name):
            return name.id
        return None

    def lower_break(self, node):
        """A break.

        A break leaves the innermost loop. The labels of the enclosing
        loops are kept on a stack, so that the break knows which one it
        leaves.
        """
        stack = self.state.loop_stack
        if not stack:
            self.report(Problem.UNHANDLED_NODE, node, "this break is not inside a loop")
            return
        self.emit_jump(stack[-1]["break"], node)

    def lower_continue(self, node):
        """A continue: it leaves the innermost loop too."""
        stack = self.state.loop_stack
        if not stack:
            self.report(Problem.UNHANDLED_NODE, node, "this continue is not inside a loop")
            return
        self.emit_jump(stack[-1]["continue"], node)

    def lower_delete(self, node):
        """A deletion.

        Removing a key is a STORE that says "the key is gone": the TAC has no
        other way to say it, and a store that does not say it would leave the
        key's taint in place -- which is a finding that is not there.
        """
        for target in node.targets:
            if isinstance(target, ast.Subscript):
                receiver = self.lower_expression(target.value)
                key = self.lower_key(target.slice)
                self.emit(
                    {
                        "kind": Kind.ARRAYSTORE,
                        "lhs1": receiver,
                        "lhs2": key,
                        "deleteKey": True,
                        **self.position(target),
                    }
                )
                continue
            if isinstance(target, ast.Attribute):
                receiver = self.lower_expression(target.value)
                self.emit(
                    {
                        "kind": Kind.ARRAYSTORE,
                        "lhs1": receiver,
                        "lhs2": const_op(Const.STRING, target.attr),
                        "deleteKey": True,
                        **self.position(target),
                    }
                )
                continue
            if isinstance(target, ast.Name):
                variable = var_op(target.id)
                self.declare_local(variable)
                self.emit(
                    {
                        "kind": Kind.MOVE,
                        "dest": variable,
                        "lhs1": self.emit_havoc(target),
                        **self.position(target),
                    }
                )
                self.emit_drop(
                    "expr.unset.variable",
                    "a deletion of a plain variable removes the variable's value, and the TAC has "
                    "no way to say that a variable has no value",
                    DropImpact.STRUCTURE,
                    target,
                )
                continue
            self.report(
                Problem.UNHANDLED_NODE, target, "this deletion target has no TAC lowering"
            )

    def lower_decorators(self, decorators, holder_name, node):
        """Lower a list of decorators.

        A decorator runs where the function or the class is defined, and it
        is what the name holds afterwards.

        The decorator's NAME goes into the callee key: a decorator is a
        function like any other, and a rule that names one -- a framework's
        route decorator, a task decorator -- matches on the name. A key of
        ``<python>.decorator/1`` says nothing at all.
        """
        for decorator in decorators:
            value = self.lower_expression(decorator)
            holder = var_op(holder_name)
            self.declare_local(holder)
            applied = self.state.new_temp()
            name = self.decorator_name(decorator)
            owner = self.decorator_owner(decorator)
            arity = 1
            if isinstance(decorator, ast.Call):
                arity = 1 + len(decorator.args)
            self.emit(
                {
                    "kind": Kind.CALL,
                    "dest": applied,
                    "calleeSig": "%s.%s/%d" % (owner, name or "<decorator>", arity),
                    "args": [
                        const_op(Const.STRING, owner),
                        value,
                        holder,
                    ],
                    "argCount": arity,
                    **self.position(node),
                }
            )
            self.emit(
                {
                    "kind": Kind.MOVE,
                    "dest": holder,
                    "lhs1": applied,
                    **self.position(node),
                }
            )

    def lower_function_declaration(self, node, enclosing_class):
        """A function that is declared in the stream being lowered.

        The function itself becomes a function of its own. What stays in the
        stream is its DECORATORS: a decorator runs where the function is
        defined, and it is what the name of the function holds afterwards.
        """
        self.lower_decorators(node.decorator_list, node.name, node)
        return self.lower_function(node, enclosing_class)

    def lower_assign(self, node):
        """An assignment: ``a = b``."""
        value = self.lower_expression(node.value)
        for target in node.targets:
            self.lower_write(target, value, node)

    def lower_ann_assign(self, node):
        """An annotated assignment: ``a: T = b``.

        The annotation is EVALUATED when the statement runs, so a call
        inside it is a call the program makes.
        """
        value = self.lower_expression(node.value) if node.value else None
        if node.annotation is not None:
            self.lower_expression(node.annotation)
        annotation = self.annotation_name(node.annotation)
        if isinstance(node.target, ast.Name) and annotation:
            self.state.types[node.target.id] = annotation
        if value is not None:
            self.lower_write(node.target, value, node)

    def lower_aug_assign(self, node):
        """A compound assignment: ``a += b``.

        It reads the target, combines it, and writes it back. The read and
        the write are separate instructions, because the engine tracks the
        value of a location, not the statement that changed it.
        """
        current = self.lower_expression(node.target)
        right = self.lower_expression(node.value)
        operator = BINARY_OPERATORS.get(type(node.op))
        approximation = APPROXIMATED_OPERATORS.get(type(node.op))
        if approximation is not None:
            # The operator is one the TAC does not have, so it is modelled
            # as the closest thing the TAC has -- and the difference is
            # reported, because it IS a difference.
            operator, note = approximation
            self.report(
                Problem.SOURCE_LOWERED,
                node,
                note,
                DropImpact.VALUE if operator is not None else DropImpact.SEMANTICS,
            )
        if operator is None:
            self.report(Problem.UNHANDLED_NODE, node, "this operator has no TAC lowering")
            return self.emit_havoc(node)
        value = self.state.new_temp(self.tac_type_of_expression(node.target))
        self.emit(
            {
                "kind": Kind.BINOP,
                "dest": value,
                "lhs1": current,
                "lhs2": right,
                "binop": operator,
                **self.position(node),
            }
        )
        self.lower_write(node.target, value, node)

    def lower_write(self, target, value, node):
        """A write to a location.

        A name is a local variable; an attribute and a subscript are entries
        of a namespace, so they are container stores with the key as the
        index.

        <p>A name that lives in a SCOPE is not a local: it is the module's
        own name, a ``global`` name, a ``nonlocal`` name, or an attribute of
        a class. So the write lands in that scope, and every function that
        reads the name finds it.
        """
        if isinstance(target, ast.Name):
            slot = self.slot_of(target.id)
            if slot is not None:
                self.write_slot(slot, target.id, value, target)
                self.infer_type_of(
                    target.id,
                    node.value if isinstance(node, ast.Assign) else None,
                    value,
                )
                return
            # The type is worked out BEFORE the variable is built, because the
            # variable carries it: a copy of a typed value is a typed value,
            # and the engine reasons about a value's range.
            self.infer_type_of(
                target.id,
                node.value if isinstance(node, ast.Assign) else None,
                value,
            )
            variable = var_op(self.comp_local(target.id), self.tac_type_of_variable(target.id))
            self.declare_local(variable)
            # A variable that holds a closure: the call of that variable
            # has to reach the closure's body, so the closure is recorded
            # against the variable.
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Lambda):
                closure = self.lambda_by_node.get(node.value)
                if closure is not None:
                    self.state.lambda_by_var[target.id] = closure
            else:
                # The variable holds something else now, so a call of it is
                # a call of that value and not of the closure.
                self.state.lambda_by_var.pop(target.id, None)
            self.emit(
                {
                    "kind": Kind.MOVE,
                    "dest": variable,
                    "lhs1": value,
                    **self.position(target),
                }
            )
            return
        if isinstance(target, ast.Attribute):
            receiver = self.lower_expression(target.value)
            key = const_op(Const.STRING, target.attr)
            # The owner of an attribute is the class the receiver is an
            # instance of: two classes may declare an attribute of the same
            # name, and the engine's per-class field table tells them apart.
            owner = self.type_of_receiver(target.value)
            self.emit(
                {
                    "kind": Kind.ARRAYSTORE,
                    "lhs1": receiver,
                    "lhs2": key,
                    "dest": value,
                    **({"ownerType": owner} if owner else {}),
                    **self.position(target),
                }
            )
            return
        if isinstance(target, ast.Subscript):
            receiver = self.lower_expression(target.value)
            key = self.lower_key(target.slice)
            self.emit(
                {
                    "kind": Kind.ARRAYSTORE,
                    "lhs1": receiver,
                    "lhs2": key,
                    "dest": value,
                    **self.position(target),
                }
            )
            return
        if isinstance(target, (ast.Tuple, ast.List)):
            # A tuple that is unpacked: the value holds the elements, and
            # each target reads its own position out of it.
            container = self.state.new_temp()
            self.emit(
                {
                    "kind": Kind.MOVE,
                    "dest": container,
                    "lhs1": value,
                    **self.position(target),
                }
            )
            for index, element in enumerate(target.elts):
                item = self.state.new_temp()
                self.emit(
                    {
                        "kind": Kind.ARRAYLOAD,
                        "dest": item,
                        "lhs1": container,
                        "lhs2": const_op(Const.INT, str(index)),
                        **self.position(target),
                    }
                )
                self.lower_write(element, item, node)
            return
        self.report(
            Problem.UNHANDLED_NODE, target, "this assignment target has no TAC lowering"
        )

    def lower_key(self, node):
        """The key of a subscript.

        A constant key names one entry; a key the analysis cannot resolve
        stands for every key.

        A SLICE has three parts -- the lower bound, the upper bound and the
        step -- and each of them is evaluated on its own. The whole slice
        used to be an unknown value, which lost every sink in a bound.
        """
        if isinstance(node, ast.Constant):
            return self.lower_expression(node)
        if isinstance(node, ast.Slice):
            parts = []
            for part in (node.lower, node.upper, node.step):
                if part is None:
                    parts.append(const_op(Const.NULL))
                else:
                    parts.append(self.lower_expression(part))
            dest = self.state.new_temp({"kind": Type.ARRAY, "component": {"kind": Type.UNKNOWN}})
            self.emit({"kind": Kind.NEWARRAY, "dest": dest, **self.position(node)})
            for index, part in enumerate(parts):
                self.emit(
                    {
                        "kind": Kind.ARRAYSTORE,
                        "lhs1": dest,
                        "lhs2": const_op(Const.INT, str(index)),
                        "dest": part,
                        **self.position(node),
                    }
                )
            return dest
        return self.lower_expression(node)

    def infer_type_of(self, name, value, lowered=None):
        """Record the type a variable was given, when the source says so.

        Python has no static types, so this is the narrow set of cases
        where the source names a class: a construction of a class that the
        module declares, and an annotation.

        A name bound to a STRING is recorded too, apart from the types: the
        `%` operator is a formatting when its left operand is a string, and
        the operator asks this question about the name it reads.

        A COPY of another variable holds what that variable holds, so it
        takes its type. That matters more than it looks: the engine reasons
        about a value's RANGE, and the range of the original does not reach
        the copy unless the copy is a typed value in the first place.

        A CALL'S RESULT is the case the lowering already answered: the call
        was lowered, and the type of the value it produced is on the operand
        the lowering handed back. That operand is passed in as `lowered`,
        because the lowering knows WHICH function was really called -- a name
        the module imports is not the builtin of the same name, and only the
        lowering can say which one it was. `input()` returns a str, and the
        rules ask whether a subscript's key is a string: a key that names an
        entry is not a position.
        """
        if value is None:
            return
        self.state.types.pop(name, None)
        self.state.string_vars.discard(name)
        if isinstance(value, ast.Call):
            function = value.func
            if isinstance(function, ast.Name) and function.id in self.defined_classes:
                self.state.types[name] = function.id
            elif isinstance(function, ast.Attribute) and function.attr in self.defined_classes:
                self.state.types[name] = function.attr
            else:
                # A call's RESULT: the type the callee declares it returns.
                returned = self.return_type_of_call(value)
                if returned:
                    self.state.types[name] = returned
                elif self.lowered_type_is(lowered, Type.STRING):
                    # The call's OWN result type: the lowering worked it out, and
                    # `input()` returns a str. The name is recorded as holding a
                    # string, apart from the types too, because the `%` operator
                    # asks the same question about the name it reads.
                    self.state.types[name] = "str"
                    self.state.string_vars.add(name)
                elif self.lowered_builtin_type(lowered):
                    # The call MADE an object of a built-in type: `dict()` makes
                    # a dictionary. The lowering is the place that decided WHICH
                    # function was really called, so the answer comes from there
                    # and not from the spelling in the source.
                    self.state.types[name] = self.lowered_builtin_type(lowered)
                else:
                    # A call's result whose KIND the lowering worked out: an int
                    # is an int, and the NAME is what the owner of the NEXT call
                    # is named after. Without it the name that holds the value
                    # has no type, the call on it has no owner, and the key
                    # becomes a placeholder that no catalogue may claim.
                    kind_name = self.type_name_of_kind(lowered)
                    if kind_name:
                        self.state.types[name] = kind_name
        elif isinstance(value, ast.Name):
            source = self.state.types.get(value.id)
            if source:
                self.state.types[name] = source
        elif isinstance(value, ast.Constant):
            # A literal's type is the one thing the source states outright.
            # It matters here because a variable's type has to be the SAME on
            # every path: a name that holds an int on one branch and an
            # unknown on another is an unknown.
            literal = value.value
            if isinstance(literal, bool):
                self.state.types[name] = "bool"
            elif isinstance(literal, int):
                self.state.types[name] = "int"
            elif isinstance(literal, float):
                self.state.types[name] = "float"
            elif isinstance(literal, str):
                self.state.types[name] = "str"
                self.state.string_vars.add(name)
        elif isinstance(value, ast.JoinedStr):
            self.state.types[name] = "str"
            self.state.string_vars.add(name)
        elif isinstance(value, (ast.List, ast.Tuple)):
            self.state.types[name] = "list"
        elif isinstance(value, ast.Dict):
            # A dictionary literal: a MAPPING. The kind of the container is what
            # says whether a subscript names an entry or a position, so the
            # literal's kind is recorded like every other name's kind.
            self.state.types[name] = "dict"
        elif isinstance(value, ast.Set):
            # A set literal: not a sequence either, and not a mapping. The kind
            # of the container is what says whether a subscript names a
            # position, and a set has no subscript at all.
            self.state.types[name] = "set"

    def lowered_type_is(self, lowered, kind):
        """Whether a lowered value carries the given type kind.

        The lowered operand is the dictionary the wire carries: a variable
        operand with its type under "type", and the type's kind under "kind".
        A value that is not an operand -- a literal, a havoc -- carries no type,
        and the answer is no.
        """
        if not isinstance(lowered, dict):
            return False
        type_ = lowered.get("type")
        if not isinstance(type_, dict):
            return False
        return type_.get("kind") == kind

    def type_name_of_kind(self, lowered):
        """The Python type a lowered value's KIND names, when the kind says one.

        <p>The lowering worked out what KIND a call's result has, and a kind says
        a Python type: a STRING is a str, an INT is an int, a BOOLEAN is a bool,
        a DOUBLE is a float. The NAME is what the rest of the side car records
        -- ``state.types`` holds names -- and it is what the owner of the next
        call is named after.

        <p><b>What this does not claim.</b> An ARRAY is not one type: a list, a
        tuple, a dict and a set are all arrays on the wire, so no name is stated
        for an array here. A CLASS is not one either -- the name of the class is
        what a construction says, and that is answered where the construction is.
        """
        if not isinstance(lowered, dict):
            return None
        type_ = lowered.get("type")
        if not isinstance(type_, dict):
            return None
        kind = type_.get("kind")
        if kind == Type.STRING:
            return "str"
        if kind in (Type.INT, Type.LONG):
            return "int"
        if kind == Type.BOOLEAN:
            return "bool"
        if kind in (Type.DOUBLE, Type.FLOAT):
            return "float"
        return None

    def lowered_builtin_type(self, lowered):
        """The built-in type a lowered value is an instance of, when it says so.

        A call to a built-in TYPE makes an object of that type: `dict()` makes
        a dictionary. The lowering typed the value it produced, and the type it
        named is the runtime's own -- a class the program declares is not one of
        them -- so a class of the program is not mistaken for a built-in type.

        The answer is the type's NAME, which is what the rest of the side car
        records: `state.types` holds names, and `tac_type_of_name` turns a name
        into the type the wire carries.
        """
        if not isinstance(lowered, dict):
            return None
        type_ = lowered.get("type")
        if not isinstance(type_, dict):
            return None
        if type_.get("kind") != Type.CLASS:
            return None
        name = type_.get("name")
        if not isinstance(name, str) or not name:
            return None
        if name.split(".")[-1] not in BUILTIN_TYPE_NAMES:
            return None
        return name

    def lower_if(self, node):
        """An if statement."""
        self.state.new_scope()
        condition = self.lower_condition(node.test)
        then_label = self.state.new_label("L")
        else_label = self.state.new_label("L")
        end_label = self.state.new_label("L")
        self.emit_branch(
            condition["operand"], then_label, else_label, condition["guard"], node
        )
        self.emit_label(then_label, LabelKind.BLOCK, node)
        self.lower_body(node.body)
        self.emit_jump(end_label, node)
        self.emit_label(else_label, LabelKind.BLOCK, node)
        if node.orelse:
            self.lower_body(node.orelse)
        self.emit_label(end_label, LabelKind.BLOCK, node)

    def lower_while(self, node):
        """A while loop.

        The loop's ``else`` runs when the loop finished WITHOUT a break, so
        the break's target has to SKIP it. That is why the loop's end and
        the loop's BODY end are two different labels: the break goes to the
        body end, and the body end jumps over the ``else`` to the end.
        """
        self.state.new_scope()
        condition_label = self.state.new_label("L")
        body_label = self.state.new_label("L")
        body_end_label = self.state.new_label("L")
        end_label = self.state.new_label("L")
        self.emit_jump(condition_label, node)
        self.emit_label(condition_label, LabelKind.LOOP_HEAD, node)
        condition = self.lower_condition(node.test)
        self.emit_branch(
            condition["operand"], body_label, end_label, condition["guard"], node
        )
        self.emit_label(body_label, LabelKind.BLOCK, node)
        outer_break, outer_continue = self.state.break_label, self.state.continue_label
        self.state.break_label = body_end_label
        self.state.continue_label = condition_label
        self.state.loop_stack.append(
            {"kind": "loop", "break": body_end_label, "continue": condition_label}
        )
        self.lower_body(node.body)
        self.state.loop_stack.pop()
        self.state.break_label, self.state.continue_label = outer_break, outer_continue
        self.emit_jump(condition_label, node)
        self.emit_label(body_end_label, LabelKind.LOOP_BODY_END, node)
        self.emit_jump(end_label, node)
        self.emit_label(end_label, LabelKind.LOOP_END, node)
        if node.orelse:
            self.lower_body(node.orelse)

    def lower_for(self, node):
        """A for loop.

        The loop reads the iterable by index, and its bound is the iterable's
        length -- a call to the language's own ``len``, under a synthetic
        owner: the TAC has no length, and a stand-in says so. A ``range`` is
        the exception: its own numbers are the bound.

        Python iterates an iterable through ``__iter__`` and ``__next__``.
        When the iterable's type is not known, those calls are made, so
        that the protocol is visible to a rule that names it; when the type
        IS known, the element is read by index, which is what the protocol
        would have produced.

        The element of the protocol branch is the RESULT of ``__next__``.
        Python's ``__next__`` returns the element itself -- it is not a
        pair of a value and a done flag, the way JavaScript's iterator
        result is -- so there is nothing to take apart, and the loop
        variable IS the call's result. Reading a ``["value"]`` out of it
        would be reading a member of the element, which is a different
        thing entirely.

        A ``range`` is neither of those: its values are NUMBERS, and the
        side car knows them. So the loop counts them -- the counter starts
        at the range's start, grows by its step, and stops before its stop
        -- and the counter IS the value the loop variable holds. The
        protocol is not used, because the loop is not over something
        unknown.

        The loop's ``else`` runs when the loop finished WITHOUT a break, so
        the break's target has to skip it.
        """
        self.state.new_scope()
        iterable = self.lower_expression(node.iter)
        iterable_type = self.type_of_expression(node.iter)
        # The values of a range are numbers the side car knows, so the loop
        # counts them instead of asking an iterator for them. The call is the
        # LAST thing lowered here, so its arguments are the ones the loop
        # walks over.
        range_spec = self.range_spec(node)
        bound = self.state.new_temp(Type.INT)
        start_operand = None
        step_operand = None
        if range_spec is not None:
            start_operand, step_operand, stop_operand = range_spec
            # The loop ends at the range's STOP, not at the number of its
            # values: the counter starts at the range's start, so it is the
            # stop it reaches last.
            self.emit(
                {
                    "kind": Kind.MOVE,
                    "dest": bound,
                    "lhs1": stop_operand,
                    **self.position(node),
                }
            )
        else:
            self.emit(
                {
                    "kind": Kind.CALL,
                    "dest": bound,
                    "calleeSig": synthetic_signature("len", 1),
                    "args": [const_op(Const.STRING, SYNTHETIC_OWNER), iterable],
                    **self.position(node),
                }
            )
        protocol_owner = iterable_type or UNKNOWN_OWNER
        iterator = None
        if range_spec is None and iterable_type is None:
            # The type is not known, so the protocol is modelled: it is what
            # Python actually does, and it is the only shape that is right
            # for a generator or an iterator.
            iterator = self.state.new_temp()
            self.emit(
                {
                    "kind": Kind.CALL,
                    "dest": iterator,
                    "calleeSig": "%s.__iter__/0" % protocol_owner,
                    "args": [iterable],
                    "argCount": 0,
                    **self.position(node),
                }
            )
            self.emit_drop(
                "ctrl.iter.protocol",
                "the iterable's type is not known, so the loop is modelled through the "
                "__iter__ and __next__ protocol, and its bound is the iterable's length",
                DropImpact.STRUCTURE,
                node,
            )
        index = self.state.new_temp(Type.INT)
        self.emit(
            {
                "kind": Kind.MOVE,
                "dest": index,
                "lhs1": start_operand if start_operand is not None else const_op(Const.INT, "0"),
                **self.position(node),
            }
        )
        condition_label = self.state.new_label("L")
        body_label = self.state.new_label("L")
        body_end_label = self.state.new_label("L")
        end_label = self.state.new_label("L")
        self.emit_jump(condition_label, node)
        self.emit_label(condition_label, LabelKind.LOOP_HEAD, node)
        comparison = self.state.new_temp(Type.BOOLEAN)
        self.emit(
            {
                "kind": Kind.BINOP,
                "dest": comparison,
                "lhs1": index,
                "lhs2": bound,
                "binop": "LT",
                **self.position(node),
            }
        )
        self.emit_branch(
            comparison,
            body_label,
            end_label,
            {"kind": Guard.COMPARE, "lhs": index, "op": "LT", "rhs": bound},
            node,
        )
        self.emit_label(body_label, LabelKind.BLOCK, node)
        if range_spec is not None:
            # The counter IS the value: the range's numbers are the counter's
            # own values, so the loop variable is a copy of the counter.
            element = self.state.new_temp(Type.INT)
            self.emit(
                {
                    "kind": Kind.MOVE,
                    "dest": element,
                    "lhs1": index,
                    **self.position(node),
                }
            )
        elif iterator is not None:
            element = self.state.new_temp()
            # The element IS the result of __next__: Python's __next__ returns
            # the element, not a pair of a value and a done flag.
            self.emit(
                {
                    "kind": Kind.CALL,
                    "dest": element,
                    "calleeSig": "%s.__next__/0" % protocol_owner,
                    "args": [iterator],
                    "argCount": 0,
                    **self.position(node),
                }
            )
        else:
            element = self.state.new_temp()
            self.emit(
                {
                    "kind": Kind.ARRAYLOAD,
                    "dest": element,
                    "lhs1": iterable,
                    "lhs2": index,
                    **self.position(node),
                }
            )
        self.lower_write(node.target, element, node)
        outer_break, outer_continue = self.state.break_label, self.state.continue_label
        self.state.break_label = body_end_label
        self.state.continue_label = body_end_label
        self.state.loop_stack.append(
            {"kind": "loop", "break": body_end_label, "continue": body_end_label}
        )
        self.lower_body(node.body)
        self.state.loop_stack.pop()
        self.state.break_label, self.state.continue_label = outer_break, outer_continue
        incremented = self.state.new_temp(Type.INT)
        self.emit(
            {
                "kind": Kind.BINOP,
                "dest": incremented,
                "lhs1": index,
                "lhs2": step_operand if step_operand is not None else const_op(Const.INT, "1"),
                "binop": "ADD",
                **self.position(node),
            }
        )
        self.emit(
            {
                "kind": Kind.MOVE,
                "dest": index,
                "lhs1": incremented,
                **self.position(node),
            }
        )
        self.emit_jump(condition_label, node)
        self.emit_label(body_end_label, LabelKind.LOOP_BODY_END, node)
        self.emit_jump(end_label, node)
        self.emit_label(end_label, LabelKind.LOOP_END, node)
        if node.orelse:
            self.lower_body(node.orelse)

    def range_spec(self, node):
        """The numbers a ``range`` walks over: its start, its step, its stop.

        Python's ``range`` is a sequence of NUMBERS, and the loop variable of
        ``for x in range(...)`` is one of them. The side car knows what they
        are, so the loop does not have to ask an iterator for them.

        The loop COUNTS them: the counter starts at the START, grows by the
        STEP, and stops before the STOP. So the counter IS the value the loop
        variable holds, and the comparison that ends the loop is a comparison
        against the STOP.

        Only a range that goes UP is modelled: the counter has to grow, or
        the loop does not end where the program says it does. A range with a
        step that is not a number the side car can see is left to the
        iteration protocol, which says nothing it cannot support.

        @param node the for statement
        @return a triple of operands -- the start, the step and the stop --
            or None when the iterable is not an ascending call of the
            built-in ``range``
        """
        iterable = node.iter
        if not isinstance(iterable, ast.Call) or not isinstance(iterable.func, ast.Name):
            return None
        callee = self.resolve_callee(iterable)
        if callee.get("owner") != "builtins" or callee.get("method") != "range":
            return None
        if not self.range_is_the_builtin():
            return None
        count = len(iterable.args)
        if count < 1 or count > 3:
            return None
        # The call was lowered already, so the instruction carries the
        # arguments: reading them here does not lower them a second time.
        instructions = self.state.instructions
        if not instructions:
            return None
        instruction = instructions[-1]
        if instruction.get("kind") != Kind.CALL:
            return None
        if instruction.get("calleeSig") != "builtins.range/%d" % count:
            return None
        if instruction.get("namedArgs"):
            # A keyword argument says WHICH parameter it is, and the
            # positional list does not say that.
            return None
        passed = instruction.get("args") or []
        if len(passed) != count + 1:
            # The first argument is the receiver, and the rest are the ones
            # the program passed.
            return None
        program_args = passed[1:]
        if count == 1:
            # range(stop) walks 0, 1, 2, ...
            start, step, stop = None, None, program_args[0]
        elif count == 2:
            # range(start, stop)
            start, step, stop = program_args[0], None, program_args[1]
        else:
            # range(start, stop, step)
            start, step, stop = program_args[0], program_args[2], program_args[1]
        step_value = 1 if step is None else self.constant_of(step)
        if step_value is None or step_value <= 0:
            return None
        return (
            start if start is not None else const_op(Const.INT, "0"),
            step if step is not None else const_op(Const.INT, "1"),
            stop,
        )

    def range_is_the_builtin(self):
        """Whether the name ``range`` still means Python's own.

        A call is resolved by NAME, so a program that binds its own
        ``range`` -- as a variable, as a function of the module, or as a
        class -- means something else by it, and the loop is not over a
        sequence of numbers.
        """
        if "range" in self.defined_functions or "range" in self.defined_classes:
            return False
        if "range" in self.module_value_names:
            return False
        scope_names = getattr(self.state, "scope_names", None) or set()
        return "range" not in scope_names

    def constant_of(self, operand):
        """The integer an operand is, when it is an integer constant.

        @param operand the operand to read
        @return the number, or None when the operand is not an integer
            constant
        """
        if not isinstance(operand, dict) or operand.get("kind") != "CONST":
            return None
        if operand.get("constKind") != Const.INT:
            return None
        value = operand.get("value")
        if value is None:
            return None
        try:
            return int(value)
        except (TypeError, ValueError):
            return None

    def lower_with(self, node):
        """A with statement.

        The target is bound to the value ``__enter__`` RETURNS, and not to
        the context manager itself: ``with open(f) as fh`` binds the file
        object, and the file object is what ``open(f).__enter__()`` gives
        back.

        ``__exit__`` is called when the block ends, whatever happened in it.
        """
        resource_vars = []
        context_values = []
        for item in node.items:
            value = self.lower_expression(item.context_expr)
            context_values.append(value)
            owner = self.type_of_expression(item.context_expr) or UNKNOWN_OWNER
            entered = self.state.new_temp()
            self.emit(
                {
                    "kind": Kind.CALL,
                    "dest": entered,
                    "calleeSig": "%s.__enter__/0" % owner,
                    "args": [value],
                    "argCount": 0,
                    **self.position(node),
                }
            )
            if item.optional_vars is None:
                continue
            if isinstance(item.optional_vars, ast.Name):
                variable = var_op(item.optional_vars.id)
                self.declare_local(variable)
                self.emit(
                    {
                        "kind": Kind.MOVE,
                        "dest": variable,
                        "lhs1": entered,
                        **self.position(node),
                    }
                )
                resource_vars.append(item.optional_vars.id)
            else:
                self.lower_write(item.optional_vars, entered, node)
        self.lower_body(node.body)
        for value, owner in zip(
            context_values,
            [
                self.type_of_expression(item.context_expr) or UNKNOWN_OWNER
                for item in node.items
            ],
        ):
            self.emit(
                {
                    "kind": Kind.CALL,
                    "dest": self.state.new_temp(),
                    "calleeSig": "%s.__exit__/2" % owner,
                    "args": [value, const_op(Const.NULL), const_op(Const.BOOL, "false")],
                    "argCount": 2,
                    **self.position(node),
                }
            )
        if resource_vars:
            self.state.try_regions.append(
                {
                    "tryStart": -1,
                    "tryEnd": -1,
                    "catchStart": -1,
                    "catchEnd": -1,
                    "catchLabels": [],
                    "catchTypes": [],
                    "finallyLabel": None,
                    "finallyStart": -1,
                    "finallyEnd": -1,
                    # A `with` is a try/finally the COMPILER makes: there is
                    # no `finally` in the source, and there is one in the
                    # run-time.
                    "syntheticFinally": True,
                    "finallyExits": [],
                    "resourceVars": resource_vars,
                }
            )

    def lower_match(self, node):
        """A match statement.

        Python picks the FIRST case whose pattern matches, and a case with
        a guard matches only when the guard holds. So the cases become a
        chain of tests -- and every case's BODY is lowered: a body that is
        not lowered is a body whose findings are not there.
        """
        self.state.new_scope()
        subject = self.lower_expression(node.subject)
        cases = node.cases or []
        end_label = self.state.new_label("L")
        no_match_label = self.state.new_label("L")
        body_labels = [self.state.new_label("L") for _ in cases]
        region = {
            "id": "R%d" % (len(self.state.branch_regions) + 1),
            "kind": "MATCH",
            "subject": subject,
            "cases": [],
            "defaultLabel": None,
            "fallThrough": False,
        }

        for index, case in enumerate(cases):
            test_label = self.state.new_label("L")
            next_label = (
                self.state.new_label("L") if index + 1 < len(cases) else no_match_label
            )
            self.emit_label(test_label, LabelKind.SWITCH_CASE, case)
            operand, guard = self.match_pattern_test(case.pattern, subject)
            self.emit_branch(operand, body_labels[index], next_label, guard, case)
            region["cases"].append(
                {
                    "id": "C%d" % (index + 1),
                    "guards": [guard],
                    "bodyLabel": body_labels[index],
                    "nextLabel": next_label,
                }
            )
            if case.guard is not None:
                # A case with a guard matches only when the guard holds.
                guard_operand = self.lower_expression(case.guard)
                self.emit_branch(
                    guard_operand,
                    body_labels[index],
                    next_label,
                    {"kind": Guard.TRUTHINESS, "operand": guard_operand, "sense": "TRUE"},
                    case,
                )
            self.emit_label(next_label, LabelKind.SWITCH_CASE, case)

        # No case matched: Python raises. The TAC has a THROW, so the path
        # ends there rather than carrying on with an unknown value.
        self.emit_label(no_match_label, LabelKind.BLOCK, node)
        self.emit(
            {
                "kind": Kind.THROW,
                "lhs1": const_op(Const.STRING, "MatchError"),
                "ctorType": {"kind": Type.CLASS, "name": "MatchError"},
                **self.position(node),
            }
        )

        for index, case in enumerate(cases):
            self.emit_label(body_labels[index], LabelKind.BLOCK, case)
            self.match_pattern_bindings(case.pattern, subject)
            self.lower_body(case.body)
            self.emit_jump(end_label, case)
        self.emit_label(end_label, LabelKind.BLOCK, node)
        self.state.branch_regions.append(region)

    def match_pattern_test(self, pattern, subject):
        """The test a match pattern is.

        A literal pattern is an equality test; a class pattern is a type
        test; and a pattern that binds a name matches anything.
        """
        if isinstance(pattern, ast.MatchValue):
            value = self.lower_expression(pattern.value)
            dest = self.state.new_temp(Type.BOOLEAN)
            self.emit(
                {
                    "kind": Kind.BINOP,
                    "dest": dest,
                    "lhs1": subject,
                    "lhs2": value,
                    "binop": "EQ",
                    **self.position(pattern),
                }
            )
            return dest, {"kind": Guard.COMPARE, "lhs": subject, "op": "EQ", "rhs": value}
        if isinstance(pattern, ast.MatchClass):
            type_name = self.annotation_name(pattern.cls) or "object"
            dest = self.state.new_temp(Type.BOOLEAN)
            self.emit(
                {
                    "kind": Kind.INSTANCEOF,
                    "dest": dest,
                    "lhs1": subject,
                    "ctorType": {"kind": Type.CLASS, "name": type_name},
                    **self.position(pattern),
                }
            )
            return dest, {
                "kind": Guard.TYPE_TEST,
                "operand": subject,
                "type": {"kind": Type.CLASS, "name": type_name},
                "negated": False,
            }
        if isinstance(pattern, ast.MatchAs):
            if pattern.pattern is not None:
                return self.match_pattern_test(pattern.pattern, subject)
            return (
                subject,
                {"kind": Guard.TRUTHINESS, "operand": subject, "sense": "TRUE"},
            )
        if isinstance(pattern, ast.MatchStar):
            return (
                subject,
                {"kind": Guard.TRUTHINESS, "operand": subject, "sense": "TRUE"},
            )
        # A mapping or a sequence pattern: what it matches is not
        # statically known, so the test is the subject's own truth.
        return (
            subject,
            {"kind": Guard.TRUTHINESS, "operand": subject, "sense": "TRUE"},
        )

    def match_pattern_bindings(self, pattern, subject):
        """Bind the names a match pattern captures.

        A capture binds the VALUE it captured and not the thing that was
        matched: ``case {"a": x}`` binds x to the entry under "a", and
        ``case [x, y]`` binds x to the first element and y to the second.
        A name that was never bound is a name the program reads that does
        not exist.
        """
        if isinstance(pattern, ast.MatchAs):
            if pattern.pattern is not None:
                self.match_pattern_bindings(pattern.pattern, subject)
            if pattern.name:
                # `case [x] as whole:` binds the inner captures AND the
                # whole matched value.
                self.bind_capture(pattern.name, subject, pattern)
            return
        if isinstance(pattern, ast.MatchStar):
            # `case [a, *rest]`: the rest is the elements that are left.
            # The TAC cannot subtract the named ones from the sequence, so
            # the rest holds the whole sequence -- more than it should, and
            # more is the safe direction.
            if pattern.name:
                self.bind_capture(pattern.name, subject, pattern)
                self.report(
                    Problem.SOURCE_LOWERED,
                    pattern,
                    "the elements a sequence pattern does not name are not subtracted from the "
                    "subject, so the rest holds the whole sequence",
                    DropImpact.VALUE,
                )
            return
        if isinstance(pattern, ast.MatchClass):
            for sub in pattern.patterns or ():
                self.match_pattern_bindings(sub, subject)
            for keyword, sub in self.match_class_keywords(pattern):
                # A keyword capture reads the entry of that name: the
                # keyword IS the name of the entry.
                value = self.state.new_temp()
                self.emit(
                    {
                        "kind": Kind.ARRAYLOAD,
                        "dest": value,
                        "lhs1": subject,
                        "lhs2": const_op(Const.STRING, keyword),
                        **self.position(pattern),
                    }
                )
                self.match_pattern_bindings(sub, value)
            return
        if isinstance(pattern, ast.MatchSequence):
            for index, sub in enumerate(pattern.patterns or ()):
                if isinstance(sub, ast.MatchStar):
                    # The star holds the elements that are left, so it reads
                    # the whole sequence and not the element at its place.
                    self.match_pattern_bindings(sub, subject)
                    continue
                element = self.state.new_temp()
                self.emit(
                    {
                        "kind": Kind.ARRAYLOAD,
                        "dest": element,
                        "lhs1": subject,
                        "lhs2": const_op(Const.INT, str(index)),
                        **self.position(pattern),
                    }
                )
                self.match_pattern_bindings(sub, element)
            return
        if isinstance(pattern, ast.MatchMapping):
            keys = pattern.keys or ()
            values = pattern.patterns or ()
            for key, value_pattern in zip(keys, values):
                self.match_pattern_bindings(
                    value_pattern, self.match_mapping_entry(pattern, key, subject)
                )
            if pattern.rest:
                # `**rest` holds the entries the other patterns did not
                # name. The TAC cannot subtract the named ones from the
                # subject, so the rest holds the whole subject -- more than
                # it should, and more is the safe direction.
                self.bind_capture(pattern.rest, subject, pattern)
                if values:
                    self.report(
                        Problem.SOURCE_LOWERED,
                        pattern,
                        "the entries a mapping pattern does not name are not subtracted from the "
                        "subject, so the rest holds the whole subject",
                        DropImpact.VALUE,
                    )
            return

    def bind_capture(self, name, value, node):
        """Bind a name a pattern captures."""
        variable = var_op(name)
        self.declare_local(variable)
        self.emit(
            {
                "kind": Kind.MOVE,
                "dest": variable,
                "lhs1": value,
                **self.position(node),
            }
        )

    def match_class_keywords(self, pattern):
        """The keyword captures of a class pattern, as (name, pattern) pairs.

        The shape of the AST changed between Python versions: the names
        used to be in the patterns themselves, as (name, pattern) pairs,
        and they are now a list of names beside the patterns. So the shape
        is READ and not assumed -- assuming it is how a sidecar ends up
        working on one version of Python and failing on another.
        """
        entries = pattern.kwd_patterns or ()
        if entries and isinstance(entries[0], tuple):
            return [(entry[0], entry[1]) for entry in entries]
        names = list(getattr(pattern, "kwd_attrs", None) or ())
        return list(zip(names, entries))

    def match_mapping_key_expression(self, key):
        """The expression a mapping pattern's key names, or None.

        The shape of the AST changed here too: a key used to be a
        PATTERN and it is now an EXPRESSION. A key that names no value
        gives None.
        """
        if isinstance(key, ast.MatchValue):
            return key.value
        if isinstance(key, ast.expr):
            return key
        return None

    def match_mapping_entry(self, pattern, key, subject):
        """The entry of the subject a mapping pattern names.

        A key that names a value says which entry it is: ``case {"a": x}``
        names the entry under "a", and ``case {Color.RED: v}`` names the
        entry under that value. A key that names no value says nothing
        here, so the entry is not read and the difference is reported.
        """
        expression = self.match_mapping_key_expression(key)
        if expression is not None:
            name = self.lower_expression(expression)
            entry = self.state.new_temp()
            self.emit(
                {
                    "kind": Kind.ARRAYLOAD,
                    "dest": entry,
                    "lhs1": subject,
                    "lhs2": name,
                    **self.position(pattern),
                }
            )
            return entry
        self.report(
            Problem.SOURCE_LOWERED,
            pattern,
            "the key of a mapping pattern does not name a value, so the entry it matches is "
            "not read",
            DropImpact.VALUE,
        )
        return subject

    def lower_try(self, node):
        """A try / except / else / finally.

        The IR has explicit instructions for this: a CATCH_HANDLER binds
        the exception to the handler's name, and a FINALLY_ENTER marks the
        block every exit of the region runs through.

        The ``finally`` block is on the path of EVERY exit: the try body's
        normal end, each handler's normal end, and a ``return`` out of the
        region. A ``return`` is the awkward one: it leaves the function, and
        Python still runs the ``finally`` first. So the value is put aside,
        a flag says that there is one, and the function returns after the
        ``finally`` has run.
        """
        self.state.new_scope()
        has_finally = bool(node.finalbody)
        else_label = self.state.new_label("L")
        after_label = self.state.new_label("L")
        end_label = self.state.new_label("L")
        finally_label = self.state.new_label("L_FINALLY") if has_finally else None

        try_start = len(self.state.instructions)
        self.lower_body(node.body)
        try_end = len(self.state.instructions) - 1
        self.emit_jump(else_label, node)

        catch_labels = []
        catch_types = []
        catch_start = -1
        catch_end = -1
        for handler in node.handlers:
            types = self.exception_type_names(handler.type)
            type_name = types[0]
            label = self.state.new_label("L_CATCH_%s" % type_name)
            if catch_start < 0:
                catch_start = len(self.state.instructions)
            self.emit_label(label, LabelKind.CATCH_ENTRY, handler)
            if handler.name:
                variable = var_op(handler.name)
                self.declare_local(variable)
                self.emit(
                    {
                        "kind": Kind.CATCH_HANDLER,
                        "dest": variable,
                        "ctorType": self.tac_type_of_annotation(handler.type),
                        **self.position(handler),
                    }
                )
            else:
                self.emit({"kind": Kind.CATCH_HANDLER, **self.position(handler)})
            self.lower_body(handler.body)
            catch_end = len(self.state.instructions) - 1
            catch_labels.append(label)
            catch_types.append(types)
            self.emit_jump(finally_label if has_finally else after_label, handler)

        self.emit_label(after_label, LabelKind.BLOCK, node)
        self.emit_jump(end_label, node)
        self.emit_label(else_label, LabelKind.BLOCK, node)
        if node.orelse:
            self.lower_body(node.orelse)
            self.emit_jump(finally_label if has_finally else end_label, node)

        finally_start = -1
        finally_end = -1
        if has_finally:
            return_flag = self.state.new_temp(Type.INT)
            return_value = self.state.new_temp()
            self.emit(
                {
                    "kind": Kind.MOVE,
                    "dest": return_flag,
                    "lhs1": const_op(Const.INT, "0"),
                    **self.position(node),
                }
            )
            self.state.finally_stack.append(
                {"label": finally_label, "return_flag": return_flag, "return_value": return_value}
            )
            finally_start = len(self.state.instructions)
            self.emit_label(finally_label, LabelKind.FINALLY_ENTRY, node)
            self.emit(
                {
                    "kind": Kind.FINALLY_ENTER,
                    "label": finally_label,
                    "labelRef": self.label_ref_of(finally_label),
                    **self.position(node),
                }
            )
            self.lower_body(node.finalbody)
            finally_end = len(self.state.instructions) - 1
            self.state.finally_stack.pop()
            finally_done = self.state.new_label("L")
            self.emit_jump(finally_done, node)
            self.emit_label(finally_done, LabelKind.BLOCK, node)
            return_label = self.state.new_label("L")
            self.emit_branch(
                return_flag,
                return_label,
                end_label,
                {
                    "kind": Guard.COMPARE,
                    "lhs": return_flag,
                    "op": "NE",
                    "rhs": const_op(Const.INT, "0"),
                },
                node,
            )
            self.emit_label(return_label, LabelKind.BLOCK, node)
            self.emit({"kind": Kind.RETURN, "lhs1": return_value, **self.position(node)})
        self.emit_label(end_label, LabelKind.BLOCK, node)

        self.state.try_regions.append(
            {
                "tryStart": try_start,
                "tryEnd": try_end,
                "catchStart": catch_start,
                "catchEnd": catch_end,
                "catchLabels": catch_labels,
                "catchTypes": catch_types,
                "finallyLabel": finally_label,
                "finallyStart": finally_start,
                "finallyEnd": finally_end,
                "syntheticFinally": False,
                "finallyExits": ([finally_label] + catch_labels) if has_finally else [],
                "resourceVars": [],
            }
        )

    def thrown_type_of(self, node):
        """The type of the value a raise raises, when the source names it.

        The type is what the engine matches a catch handler against: the
        handler whose declared type is a supertype of this one is the handler
        that runs, and the handlers after it do not. Without the type every
        handler stays reachable from every raise.

        Python has no static types, so this is the narrow set of cases where
        the source names an exception class: a construction of one, and a
        variable whose declared type is one. A raise of anything else -- a
        function's result, an attribute read -- leaves the type out rather
        than guessing it, because a wrong type here makes the engine match
        the throw to a handler that cannot catch it.
        """
        if node is None:
            return None
        name = None
        if isinstance(node, ast.Call):
            function = node.func
            if isinstance(function, ast.Name):
                name = function.id
            elif isinstance(function, ast.Attribute):
                name = function.attr
        elif isinstance(node, ast.Name):
            name = self.state.types.get(node.id)
        if not name:
            return None
        if not self.is_exception_class(name):
            return None
        return {"kind": Type.CLASS, "name": name}

    def is_exception_class(self, name):
        """Whether a name is a class that can be raised.

        A BUILT-IN exception is one the runtime provides. A class the module
        declares is one when it extends an exception -- directly, or through
        the module's own classes.
        """
        if not name:
            return False
        simple = name.split(".")[-1]
        if simple in BUILTIN_EXCEPTION_NAMES:
            return True
        return self.derives_from_exception(simple)

    def derives_from_exception(self, name, seen=None):
        """Whether a class of the module's own extends an exception."""
        seen = set() if seen is None else seen
        if name in seen:
            # A cycle in the bases: the table is broken, so nothing is
            # concluded from it.
            return False
        seen.add(name)
        for base in self.class_bases.get(name, ()):
            simple = base.split(".")[-1]
            if simple in BUILTIN_EXCEPTION_NAMES:
                return True
            if self.derives_from_exception(simple, seen):
                return True
        return False

    def exception_type_names(self, node):
        """The exception types a handler catches.

        A handler that catches several types names them in a tuple, and the
        TAC's catch handler carries ONE type: the first one is the one the
        handler binds, and the others are recorded beside it.
        """
        if node is None:
            return ["Exception"]
        if isinstance(node, ast.Tuple) and node.elts:
            names = []
            for element in node.elts:
                names.append(self.annotation_name(element) or "Exception")
            if len(names) > 1:
                self.emit_drop(
                    "exc.catch.multiType",
                    "the handler catches %s, and the TAC's catch handler carries one type, so "
                    "only the first one is bound" % " and ".join(names),
                    DropImpact.STRUCTURE,
                    node,
                )
            return names
        return [self.annotation_name(node) or "Exception"]

    # ---- expressions ----------------------------------------------------------------------

    def lower_expression(self, node):
        """Lower an expression to an operand.

        The result is an operand, not a value: an expression that produces
        a value gets a temporary, and the temporary is what the caller
        uses.
        """
        if node is None:
            return None
        if isinstance(node, ast.Constant):
            return self.lower_constant(node)
        if isinstance(node, ast.Name):
            slot = self.slot_of(node.id)
            if slot is not None:
                # The name lives in a scope, so the read finds the value
                # that scope holds: the module's own name, a ``global``
                # name, a ``nonlocal`` name, or an attribute of a class.
                return self.read_slot(slot, node.id, node)
            return var_op(self.comp_local(node.id), self.tac_type_of_variable(node.id))
        if isinstance(node, ast.Attribute):
            return self.lower_attribute_read(node)
        if isinstance(node, ast.Subscript):
            return self.lower_subscript_read(node)
        if isinstance(node, ast.BinOp):
            return self.lower_binary(node)
        if isinstance(node, ast.UnaryOp):
            return self.lower_unary(node)
        if isinstance(node, ast.BoolOp):
            return self.lower_boolop(node)
        if isinstance(node, ast.Compare):
            return self.lower_compare(node)
        if isinstance(node, ast.Call):
            return self.lower_call(node)
        if isinstance(node, ast.IfExp):
            return self.lower_ifexp(node)
        if isinstance(node, ast.Dict):
            return self.lower_dict(node)
        if isinstance(node, (ast.List, ast.Tuple)):
            return self.lower_sequence(node)
        if isinstance(node, ast.Set):
            return self.lower_set(node)
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            return self.lower_comprehension(node)
        if isinstance(node, ast.DictComp):
            return self.lower_dict_comprehension(node)
        if isinstance(node, ast.Lambda):
            # The lambda's BODY becomes a function of its own, so a sink
            # inside it is analysed. The VALUE it produces is the closure
            # OBJECT -- a container that holds the captured values.
            return self.lower_lambda(node)
        if isinstance(node, ast.Await):
            # The awaited value's result is what the expression produces.
            # The TAC has no coroutine, so the awaited value stands for it.
            return self.lower_expression(node.value)
        if isinstance(node, (ast.Yield, ast.YieldFrom)):
            # The value a generator yields is evaluated in the generator's
            # own stream, so it is lowered there: a sink inside it is a sink
            # inside the generator. The generator's STATE MACHINE carries the
            # value on to the driver.
            return self.lower_yield(node)
        if isinstance(node, ast.NamedExpr):
            value = self.lower_expression(node.value)
            self.lower_write(node.target, value, node)
            return value
        if isinstance(node, ast.JoinedStr):
            return self.lower_joined_string(node)
        if isinstance(node, ast.FormattedValue):
            return self.lower_formatted_value(node)
        if isinstance(node, ast.Starred):
            self.report(
                Problem.UNHANDLED_NODE, node, "a starred expression has no TAC lowering"
            )
            return self.emit_havoc(node)
        self.report(
            Problem.UNHANDLED_NODE, node, "this expression has no TAC lowering"
        )
        return self.emit_havoc(node)

    def lower_yield(self, node):
        """A ``yield``: the generator's state machine.

        The value is evaluated HERE, in the generator's own stream, so a sink
        inside it is a sink inside the generator. The value is put in the
        generator's own slot, and the generator resumes at the label that
        follows: the jump out of the function is the SUSPEND POINT, and the
        label is where the execution continues when the driver asks for the
        next value.

        THE ENVELOPE. The slot lives in the generator's own frame, so nothing
        outside the function can name it: a value put there never reaches the
        driver, and a value that came from outside the program never reaches
        the sink the driver feeds. The envelope is the object the generator
        RETURNS, and the values go into it -- so the driver's own iteration
        protocol reads them out of it, the way it reads the elements out of a
        list.

        THE ENTRY IS NOT NAMED. The envelope holds a SEQUENCE, and the driver
        cannot know which of the values it gets first -- so the entry the
        value goes into is one the analysis does not name, and a read of ANY
        entry of the envelope sees it. That is the conservative direction: the
        driver may get the tainted value, so it is treated as carrying it. A
        clean value later does not take the taint away.
        """
        value = self.lower_expression(node.value) if node.value is not None else None
        if value is None:
            value = self.emit_havoc(node)
        slot = self.generator_yielded_slot()
        self.emit({"kind": Kind.MOVE, "dest": slot, "lhs1": value, **self.position(node)})
        envelope = self.generator_envelope_slot(node)
        self.emit(
            {
                "kind": Kind.ARRAYSTORE,
                "lhs1": envelope,
                "dest": value,
                **self.position(node),
            }
        )
        # THE SUSPEND POINT, and the state the execution resumes in.
        resume = self.state.new_label("L")
        self.emit_jump(resume, node, effect="SUSPEND")
        self.emit_label(resume, LabelKind.BLOCK, node)
        self.state.generator_states.append({"label": resume, "kind": "SUSPEND"})
        self.emit_drop(
            "expr.generator_yield",
            "a generator's protocol is not in the TAC: the body is one stream, so who resumes it "
            "and when is not expressed -- the values it produces reach the driver through the "
            "envelope the generator returns",
            DropImpact.SEMANTICS,
            node,
        )
        # The expression's own value: what the driver sends back into the
        # generator. It exists only once the execution has been resumed, so
        # it is produced AT the resume point.
        result = self.emit_havoc(node)
        self.emit_drop(
            "expr.generator_yield.value",
            "the value a yield expression produces is not known: it is what the driver sends back "
            "into the generator",
            DropImpact.VALUE,
            node,
        )
        return result

    def generator_yielded_slot(self):
        """The generator's own slot: the value it yields, in its own frame."""
        if self.state.generator_slot is None:
            self.state.generator_slot = var_op("gen_yielded", None, True)
            self.declare_local(self.state.generator_slot)
        return self.state.generator_slot

    def generator_envelope_slot(self, node):
        """The generator's ENVELOPE: the object that carries the values it produces.

        One per function, created on the first ``yield``. The generator
        RETURNS it, so the driver's iteration protocol reads the values out of
        it.
        """
        if self.state.generator_envelope is None:
            temp = self.state.new_temp()
            self.emit({"kind": Kind.NEWARRAY, "dest": temp, **self.position(node)})
            slot = var_op(
                "gen_envelope", {"kind": Type.ARRAY, "component": {"kind": Type.UNKNOWN}}, True
            )
            self.declare_local(slot)
            self.emit({"kind": Kind.MOVE, "dest": slot, "lhs1": temp, **self.position(node)})
            self.state.generator_envelope = slot
        return self.state.generator_envelope

    def emit_generator_envelope_return(self, node):
        """The generator's return: the envelope that carries the values it produces.

        Emitted for a function that produced something -- that is, for a
        generator -- and only when the body does not return on its own: a
        body with a ``return`` of its own already says what the function
        hands back, and two answers to one question would leave the caller
        with neither.
        """
        envelope = self.state.generator_envelope
        if envelope is None:
            return
        if self.state.has_return:
            return
        self.emit({"kind": Kind.RETURN, "lhs1": envelope, **self.position(node)})

    def lower_constant(self, node):
        """A literal."""
        value = node.value
        if value is None:
            return const_op(Const.NULL)
        if isinstance(value, bool):
            # A bool is an int in Python, so it has to be checked first.
            return const_op(Const.BOOL, "true" if value else "false")
        if isinstance(value, int):
            if -(2 ** 31) <= value < 2 ** 31:
                return const_op(Const.INT, str(value))
            if -(2 ** 63) <= value < 2 ** 63:
                return const_op(Const.LONG, str(value))
            return const_op(Const.STRING, str(value))
        if isinstance(value, float):
            return const_op(Const.DOUBLE, repr(value))
        if isinstance(value, str):
            return const_op(Const.STRING, value)
        if isinstance(value, bytes):
            return const_op(Const.STRING, value.decode("utf-8", "replace"))
        if isinstance(value, complex):
            return const_op(Const.STRING, repr(value))
        return const_op(Const.STRING, repr(value))

    def lower_attribute_read(self, node):
        """A read of an attribute.

        The key is a NAME in a namespace, so this is a container access with
        a string key and not a field access. ``obj.name`` and
        ``obj["name"]`` are the same location, and the engine's keyed
        namespace is what keeps them together.

        <p>But a name a CLASS declares is not in the instance's namespace:
        it is in the class's own scope, and that is where it lives.
        """
        scope = self.class_scope_of_attribute(node)
        if scope is not None:
            return self.read_slot(scope, node.attr, node)
        receiver = self.lower_expression(node.value)
        key = const_op(Const.STRING, node.attr)
        dest = self.state.new_temp()
        self.emit(
            {
                "kind": Kind.ARRAYLOAD,
                "dest": dest,
                "lhs1": receiver,
                "lhs2": key,
                **self.position(node),
            }
        )
        return dest

    def class_scope_of_attribute(self, node):
        """The scope a class attribute lives in, when the attribute is one.

        <p>An attribute read of a CLASS this module declares is a read of
        that class's own scope -- when the class body binds the name. The
        name is what decides it: a class body that binds a name gives the
        class that attribute.

        <p>A local that shadows the class's name is not the class, so the
        attribute belongs to the local's namespace and not to the class's.
        """
        if not isinstance(node.value, ast.Name):
            return None
        name = node.value.id
        if self.state is not None and name in self.state.shadowed_names:
            return None
        class_path = self.class_paths.get(name)
        if class_path is None:
            return None
        if node.attr not in self.class_value_names.get(class_path, ()):
            return None
        return self.class_scope_identity(class_path)

    def lower_subscript_read(self, node):
        """A read of an item: ``obj[key]``."""
        receiver = self.lower_expression(node.value)
        key = self.lower_key(node.slice)
        dest = self.state.new_temp()
        self.emit(
            {
                "kind": Kind.ARRAYLOAD,
                "dest": dest,
                "lhs1": receiver,
                "lhs2": key,
                **self.position(node),
            }
        )
        return dest

    def is_string_expression(self, node):
        """Whether an expression is a string, as far as the source says so.

        Python's ``%`` is TWO operators: the modulo of numbers and the
        formatting of a format string. Which one a piece of code means is
        decided by the type of the LEFT operand -- a string on the left makes
        it a formatting, a number makes it a modulo.

        The TAC has one operator for both, and the arithmetic one is the
        dangerous one: a modulo whose divisor may be zero is a
        divide-by-zero, so lowering ``"..." % value`` as a modulo reports a
        divide-by-zero on a piece of code that cannot divide at all.

        So the left operand is asked what it is. A literal is known, an
        f-string is known, a call to a builtin whose result is a string is
        known, and a name is known when this scope saw it bound to a string.
        A name the source says nothing about is NOT known: the operator stays
        a modulo, because a number is the reading that is safe to report.
        """
        if node is None:
            return False
        if isinstance(node, ast.Constant):
            return isinstance(node.value, str)
        if isinstance(node, ast.JoinedStr):
            return True
        if isinstance(node, ast.Name):
            return node.id in self.state.string_vars
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            return BUILTIN_RETURN_TYPES.get(node.func.id) == "str"
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
            # `"..." % a % b` formats twice: the left operand is a string
            # whenever the inner one is.
            return self.is_string_expression(node.left)
        return False

    def lower_binary(self, node):
        """A binary operator."""
        operator = BINARY_OPERATORS.get(type(node.op))
        approximation = APPROXIMATED_OPERATORS.get(type(node.op))
        if approximation is not None:
            operator, note = approximation
            self.report(Problem.SOURCE_LOWERED, node, note)
        if isinstance(node.op, ast.Mod) and self.is_string_expression(node.left):
            # The string `%` is a FORMATTING, not a modulo: the result is a
            # string, and the TAC's modulo would say the right-hand operand is
            # a divisor that may be zero.
            operator = "ADD"
            self.report(
                Problem.SOURCE_LOWERED,
                node,
                "the string % operator is modelled as a concatenation, not as a modulo",
            )
        left = self.lower_expression(node.left)
        right = self.lower_expression(node.right)
        if operator is None:
            self.report(
                Problem.UNHANDLED_NODE, node, "this operator has no TAC lowering"
            )
            return self.emit_havoc(node)
        dest = self.state.new_temp()
        self.emit(
            {
                "kind": Kind.BINOP,
                "dest": dest,
                "lhs1": left,
                "lhs2": right,
                "binop": operator,
                **self.position(node),
            }
        )
        return dest

    def lower_unary(self, node):
        """A unary operator."""
        operator = UNARY_OPERATORS.get(type(node.op))
        operand = self.lower_expression(node.operand)
        if operator is None:
            if isinstance(node.op, ast.UAdd):
                # A unary plus is a no-op: the operand is the result.
                return operand
            self.report(
                Problem.UNHANDLED_NODE, node, "this operator has no TAC lowering"
            )
            return self.emit_havoc(node)
        dest = self.state.new_temp()
        self.emit(
            {
                "kind": Kind.UNARYOP,
                "dest": dest,
                "lhs1": operand,
                "unop": operator,
                **self.position(node),
            }
        )
        return dest

    def lower_boolop(self, node):
        """A short-circuit operator: ``and`` or ``or``.

        The right operand is only evaluated when the left one says it has
        to be, so it cannot be a single BINOP: it has to be on the branch
        that reaches it. That is also what makes the taint of the right
        operand reach the result only when it is evaluated.
        """
        is_and = isinstance(node.op, ast.And)
        dest = self.state.new_temp()
        end_label = self.state.new_label("L")
        rhs_label = self.state.new_label("L")
        values = list(node.values)
        left = self.lower_expression(values[0])
        self.emit({"kind": Kind.MOVE, "dest": dest, "lhs1": left, **self.position(node)})
        self.emit_branch(
            left,
            rhs_label if is_and else end_label,
            end_label if is_and else rhs_label,
            {"kind": Guard.TRUTHINESS, "operand": left, "sense": "TRUE"},
            node,
        )
        self.emit_label(rhs_label, LabelKind.BLOCK, node)
        for value in values[1:]:
            operand = self.lower_expression(value)
            self.emit({"kind": Kind.MOVE, "dest": dest, "lhs1": operand, **self.position(node)})
        self.emit_jump(end_label, node)
        self.emit_label(end_label, LabelKind.BLOCK, node)
        return dest

    def lower_comparison_pair(self, node, operator_node, left, right):
        """One comparison of a chain: the two operands and the operator.

        The operands are already lowered: a chain evaluates each of them
        ONCE, so the operand between two comparisons is the same value in
        both.
        """
        operator = COMPARISON_OPERATORS.get(type(operator_node))
        if operator is None:
            self.report(
                Problem.UNHANDLED_NODE,
                node,
                "this comparison has no TAC lowering, so its result is unknown",
            )
            return self.emit_havoc(node)
        dest = self.state.new_temp(Type.BOOLEAN)
        self.emit(
            {
                "kind": Kind.BINOP,
                "dest": dest,
                "lhs1": left,
                "lhs2": right,
                "binop": operator,
                **self.position(node),
            }
        )
        return dest

    def lower_compare(self, node):
        """A comparison.

        A chained comparison -- ``a <= b <= c`` -- is a CONJUNCTION that
        Python evaluates left to right and stops at the first false one: it
        is ``a <= b and b <= c``, not two independent comparisons.

        The difference matters to the analysis. When every comparison is
        computed BEFORE the branch, the engine sees one boolean value and
        has to work backwards through it to learn what the branch says; when
        the second comparison is computed INSIDE the branch the first one
        opened, the engine learns it on the path that reaches it. So a chain
        is lowered the way ``and`` is: short-circuit.

        The single comparison is the same shape as before, and the chain is
        the one that changed.
        """
        operators = list(node.ops)
        comparators = list(node.comparators)
        if len(operators) == 1:
            left = self.lower_expression(node.left)
            right = self.lower_expression(comparators[0])
            return self.lower_comparison_pair(node, operators[0], left, right)

        operands = [
            self.lower_expression(node.left),
            self.lower_expression(comparators[0]),
        ]

        dest = self.state.new_temp(Type.BOOLEAN)
        end_label = self.state.new_label("L")
        value = self.lower_comparison_pair(
            node, operators[0], operands[0], operands[1]
        )
        self.emit({"kind": Kind.MOVE, "dest": dest, "lhs1": value, **self.position(node)})
        rhs_label = self.state.new_label("L")
        self.emit_branch(
            value,
            rhs_label,
            end_label,
            self.comparison_guard(node, operators[0], operands[0], operands[1]),
            node,
        )
        self.emit_label(rhs_label, LabelKind.BLOCK, node)
        for index in range(1, len(operators)):
            # The next operand is evaluated only when the comparison before it
            # held -- that is what the chain means.
            operands.append(self.lower_expression(comparators[index]))
            value = self.lower_comparison_pair(
                node, operators[index], operands[index], operands[index + 1]
            )
            self.emit(
                {"kind": Kind.MOVE, "dest": dest, "lhs1": value, **self.position(node)}
            )
            if index < len(operators) - 1:
                next_label = self.state.new_label("L")
                self.emit_branch(
                    value,
                    next_label,
                    end_label,
                    self.comparison_guard(
                        node, operators[index], operands[index], operands[index + 1]
                    ),
                    node,
                )
                self.emit_label(next_label, LabelKind.BLOCK, node)
            else:
                self.emit_jump(end_label, node)
        self.emit_label(end_label, LabelKind.BLOCK, node)
        return dest

    def comparison_guard(self, node, operator_node, left, right):
        """The guard of a comparison, for the branch that tests it.

        The guard is the COMPARISON, not the truthiness of the boolean it
        produced. A branch whose condition is a boolean temporary tells the
        engine nothing about the values: it has to work backwards through the
        temporary to learn what the branch says, and what it learns is that
        the branch tests a boolean. The comparison says what the source
        says, and that is what the engine turns into a path condition.

        So a single comparison and a chain carry the same kind of guard, and
        the range a guard puts on a value is the range the engine can use.
        """
        operator = COMPARISON_OPERATORS.get(type(operator_node))
        if operator is None:
            return {
                "kind": Guard.TRUTHINESS,
                "operand": left,
                "sense": "TRUE",
            }
        return {"kind": Guard.COMPARE, "lhs": left, "op": operator, "rhs": right}

    def lower_ifexp(self, node):
        """A conditional expression: ``a if test else b``."""
        condition = self.lower_expression(node.test)
        then_label = self.state.new_label("L")
        else_label = self.state.new_label("L")
        end_label = self.state.new_label("L")
        dest = self.state.new_temp()
        self.emit(
            {
                "kind": Kind.BRANCH,
                "lhs1": condition,
                "trueLabel": then_label,
                "falseLabel": else_label,
                **self.position(node),
            }
        )
        self.emit({"kind": Kind.LABEL, "label": then_label, **self.position(node)})
        value = self.lower_expression(node.body)
        self.emit({"kind": Kind.MOVE, "dest": dest, "lhs1": value, **self.position(node)})
        self.emit({"kind": Kind.JUMP, "label": end_label, **self.position(node)})
        self.emit({"kind": Kind.LABEL, "label": else_label, **self.position(node)})
        value = self.lower_expression(node.orelse)
        self.emit({"kind": Kind.MOVE, "dest": dest, "lhs1": value, **self.position(node)})
        self.emit({"kind": Kind.LABEL, "label": end_label, **self.position(node)})
        return dest

    def lower_sequence(self, node):
        """A list or a tuple literal."""
        # The elements are lowered FIRST, so that the array can carry the
        # type they share. An array whose component type is unknown is an
        # array the engine cannot reason about: the question a bound check
        # asks -- "is this index inside this array" -- is about the array.
        values = [self.lower_expression(element) for element in node.elts]
        component = self.component_type_of(values)
        dest = self.state.new_temp({"kind": Type.ARRAY, "component": component})
        # The literal's LENGTH is known: it is the number of elements it
        # holds. The TAC's array allocation carries its size, and an
        # allocation whose size is unknown leaves the engine unable to say
        # whether an index is in range -- which is exactly the question a
        # bound check asks.
        self.emit(
            {
                "kind": Kind.NEWARRAY,
                "dest": dest,
                "lhs1": const_op(Const.INT, str(len(node.elts))),
                **self.position(node),
            }
        )
        for index, value in enumerate(values):
            self.emit(
                {
                    "kind": Kind.ARRAYSTORE,
                    "lhs1": dest,
                    "lhs2": const_op(Const.INT, str(index)),
                    "dest": value,
                    **self.position(node.elts[index]),
                }
            )
        return dest

    def component_type_of(self, values):
        """The type the elements of a container share, when they share one.

        A container whose elements are all ints is a container of ints, and
        saying so is what lets the engine reason about what is read out of
        it. When the elements disagree, or when one of them says nothing,
        the container holds what it holds: the unknown type.
        """
        shared = None
        for value in values:
            kind = self.tac_type_of_operand(value)
            if kind is None:
                return {"kind": Type.UNKNOWN}
            if shared is None:
                shared = kind
            elif shared.get("kind") != kind.get("kind"):
                return {"kind": Type.UNKNOWN}
        return shared if shared is not None else {"kind": Type.UNKNOWN}

    def tac_type_of_operand(self, operand):
        """The TAC type of a lowered operand, when the operand carries one."""
        if not isinstance(operand, dict):
            return None
        declared = operand.get("type")
        if isinstance(declared, dict):
            return declared
        if operand.get("kind") == "CONST":
            const_kind = operand.get("constKind")
            if const_kind == Const.INT:
                return {"kind": Type.INT}
            if const_kind == Const.LONG:
                return {"kind": Type.LONG}
            if const_kind == Const.FLOAT:
                return {"kind": Type.FLOAT}
            if const_kind == Const.DOUBLE:
                return {"kind": Type.DOUBLE}
            if const_kind == Const.STRING:
                return {"kind": Type.STRING}
            if const_kind == Const.BOOL:
                return {"kind": Type.BOOLEAN}
        return None

    def lower_set(self, node):
        """A set literal.

        A set has no order, so the entries are stored under indices that
        say nothing about which entry is which.
        """
        self.report(
            Problem.SOURCE_LOWERED,
            node,
            "a set has no order, so its entries are stored under indices that say nothing about "
            "which entry is which",
        )
        dest = self.state.new_temp({"kind": Type.ARRAY, "component": {"kind": Type.UNKNOWN}})
        self.emit({"kind": Kind.NEWARRAY, "dest": dest, **self.position(node)})
        for index, element in enumerate(node.elts):
            value = self.lower_expression(element)
            self.emit(
                {
                    "kind": Kind.ARRAYSTORE,
                    "lhs1": dest,
                    "lhs2": const_op(Const.INT, str(index)),
                    "dest": value,
                    **self.position(element),
                }
            )
        return dest

    def lower_dict(self, node):
        """A dict literal.

        A dict is a keyed container: an entry is a namespace entry, and
        the key is part of its identity.
        """
        dest = self.state.new_temp({"kind": Type.ARRAY, "component": {"kind": Type.UNKNOWN}})
        self.emit({"kind": Kind.NEWARRAY, "dest": dest, **self.position(node)})
        for key_node, value_node in zip(node.keys, node.values):
            value = self.lower_expression(value_node)
            if key_node is None:
                # The `**` spread: the keys are not known here.
                self.report(
                    Problem.SOURCE_LOWERED,
                    node,
                    "a spread into a dict has no TAC lowering, so its entries are not stored",
                )
                continue
            key = self.lower_expression(key_node)
            self.emit(
                {
                    "kind": Kind.ARRAYSTORE,
                    "lhs1": dest,
                    "lhs2": key,
                    "dest": value,
                    **self.position(value_node),
                }
            )
        return dest

    def lower_comprehension(self, node):
        """A list, a set or a generator comprehension.

        A comprehension is a LOOP: the elements are produced one at a time,
        and a filter throws some of them away. So it is lowered as one --
        and the FILTER is lowered too: a filter that is not lowered is a
        sink that is not there.

        The loop variable lives in the COMPREHENSION's own scope. Python
        says so, and a leak into the enclosing scope is a fact about the
        program that is not true.
        """
        result = self.state.new_temp({"kind": Type.ARRAY, "component": {"kind": Type.UNKNOWN}})
        self.emit({"kind": Kind.NEWARRAY, "dest": result, **self.position(node)})
        self.comp_scope_stack.append({})
        try:
            self.lower_generators(
                node.generators or (),
                0,
                result,
                lambda: self.lower_comprehension_value(node, result),
            )
        finally:
            self.comp_scope_stack.pop()
        return result

    def lower_comprehension_value(self, node, result):
        """The element a comprehension produces."""
        value = self.lower_expression(node.elt)
        self.emit(
            {
                "kind": Kind.ARRAYSTORE,
                "lhs1": result,
                "lhs2": const_op(Const.INT, "0"),
                "dest": value,
                **self.position(node),
            }
        )

    def lower_dict_comprehension(self, node):
        """A dict comprehension: a loop that produces entries."""
        result = self.state.new_temp({"kind": Type.ARRAY, "component": {"kind": Type.UNKNOWN}})
        self.emit({"kind": Kind.NEWARRAY, "dest": result, **self.position(node)})
        self.comp_scope_stack.append({})
        try:
            self.lower_generators(
                node.generators or (),
                0,
                result,
                lambda: self.lower_dict_comprehension_value(node, result),
            )
        finally:
            self.comp_scope_stack.pop()
        return result

    def lower_dict_comprehension_value(self, node, result):
        """The entry a dict comprehension produces."""
        key = self.lower_expression(node.key)
        value = self.lower_expression(node.value)
        self.emit(
            {
                "kind": Kind.ARRAYSTORE,
                "lhs1": result,
                "lhs2": key,
                "dest": value,
                **self.position(node),
            }
        )

    def lower_generators(self, generators, position, result, produce):
        """Lower the generators of a comprehension as nested loops."""
        if position >= len(generators):
            produce()
            return
        generator = generators[position]
        iterable = self.lower_expression(generator.iter)
        length = self.state.new_temp(Type.INT)
        self.emit(
            {
                "kind": Kind.CALL,
                "dest": length,
                "calleeSig": synthetic_signature("len", 1),
                "args": [const_op(Const.STRING, SYNTHETIC_OWNER), iterable],
                **self.position(generator),
            }
        )
        index = self.state.new_temp(Type.INT)
        self.emit(
            {
                "kind": Kind.MOVE,
                "dest": index,
                "lhs1": const_op(Const.INT, "0"),
                **self.position(generator),
            }
        )
        head = self.state.new_label("L")
        body = self.state.new_label("L")
        increment = self.state.new_label("L")
        end = self.state.new_label("L")
        self.emit_jump(head, generator)
        self.emit_label(head, LabelKind.LOOP_HEAD, generator)
        comparison = self.state.new_temp(Type.BOOLEAN)
        self.emit(
            {
                "kind": Kind.BINOP,
                "dest": comparison,
                "lhs1": index,
                "lhs2": length,
                "binop": "LT",
                **self.position(generator),
            }
        )
        self.emit_branch(
            comparison,
            body,
            end,
            {"kind": Guard.COMPARE, "lhs": index, "op": "LT", "rhs": length},
            generator,
        )
        self.emit_label(body, LabelKind.BLOCK, generator)
        element = self.state.new_temp()
        self.emit(
            {
                "kind": Kind.ARRAYLOAD,
                "dest": element,
                "lhs1": iterable,
                "lhs2": index,
                **self.position(generator),
            }
        )
        self.bind_comprehension_target(generator.target)
        self.lower_write(generator.target, element, generator)
        # The FILTERS: an element that fails one is not produced, and the
        # expression that decides it has to be lowered.
        next_label = self.state.new_label("L")
        for condition in generator.ifs or ():
            test = self.lower_expression(condition)
            self.emit_branch(
                test,
                next_label,
                increment,
                {"kind": Guard.TRUTHINESS, "operand": test, "sense": "TRUE"},
                generator,
            )
        self.emit_label(next_label, LabelKind.BLOCK, generator)
        self.lower_generators(generators, position + 1, result, produce)
        self.emit_label(increment, LabelKind.LOOP_BODY_END, generator)
        incremented = self.state.new_temp(Type.INT)
        self.emit(
            {
                "kind": Kind.BINOP,
                "dest": incremented,
                "lhs1": index,
                "lhs2": const_op(Const.INT, "1"),
                "binop": "ADD",
                **self.position(generator),
            }
        )
        self.emit(
            {
                "kind": Kind.MOVE,
                "dest": index,
                "lhs1": incremented,
                **self.position(generator),
            }
        )
        self.emit_jump(head, generator)
        self.emit_label(end, LabelKind.LOOP_END, generator)

    def bind_comprehension_target(self, target):
        """Give a comprehension's loop variable its own local.

        Python gives a comprehension a scope of its own, and its loop
        variable does not leak into the scope around it. The TAC's locals
        are one name each, so the comprehension's variable gets a name of
        its own.
        """
        if not self.comp_scope_stack:
            return
        scope = self.comp_scope_stack[-1]
        if isinstance(target, ast.Name):
            self.comp_counter += 1
            scope[target.id] = "t_comp%d_%s" % (self.comp_counter, target.id)
            return
        if isinstance(target, (ast.Tuple, ast.List)):
            for element in target.elts:
                self.bind_comprehension_target(element)

    def comp_local(self, name):
        """The local a name lives in, when a comprehension owns it."""
        for scope in reversed(self.comp_scope_stack):
            if name in scope:
                return scope[name]
        return name

    def lower_joined_string(self, node):
        """An f-string.

        The string is the concatenation of its parts, and the taint of a
        hole reaches the string. A string with ONE hole is still a string:
        the value of the hole is not the string, and returning it would
        give the caller a number where the source had a text.
        """
        parts = []
        for value_node in node.values:
            if isinstance(value_node, ast.Constant):
                parts.append(const_op(Const.STRING, value_node.value))
            else:
                parts.append(self.lower_expression(value_node))
        if not parts:
            return const_op(Const.STRING, "")
        if len(parts) == 1:
            dest = self.state.new_temp(Type.STRING)
            self.emit(
                {
                    "kind": Kind.UNARYOP,
                    "dest": dest,
                    "lhs1": parts[0],
                    "unop": "CAST",
                    "castType": Type.STRING,
                    **self.position(node),
                }
            )
            return dest
        result = parts[0]
        for part in parts[1:]:
            dest = self.state.new_temp(Type.STRING)
            self.emit(
                {
                    "kind": Kind.BINOP,
                    "dest": dest,
                    "lhs1": result,
                    "lhs2": part,
                    "binop": "ADD",
                    **self.position(node),
                }
            )
            result = dest
        return result

    def lower_formatted_value(self, node):
        """One hole of an f-string.

        The FORMAT SPECIFICATION is part of the expression: ``f"{x:{w}}"``
        evaluates ``w``, and dropping it loses whatever ``w`` reached. An
        explicit conversion (``!r`` or ``!s``) is a cast.
        """
        value = self.lower_expression(node.value)
        if node.format_spec is not None:
            self.lower_expression(node.format_spec)
        conversion = getattr(node, "conversion", -1)
        if conversion in (114, 115):
            # ``!r`` (repr) and ``!s`` (str) are explicit conversions.
            dest = self.state.new_temp(Type.STRING)
            self.emit(
                {
                    "kind": Kind.UNARYOP,
                    "dest": dest,
                    "lhs1": value,
                    "unop": "CAST",
                    "castType": Type.STRING,
                    **self.position(node),
                }
            )
            return dest
        return value

    def lower_call(self, node):
        """A call.

        The receiver slot is reserved whether or not the call has a
        receiver object: ``args[0]`` is the receiver, ``args[1..]`` are the
        arguments. A free function has no receiver object, so the slot
        holds the MODULE's name as a constant -- the same shape the other
        front ends use for a static call.
        """
        construction = self.resolve_construction(node)
        if construction is not None:
            return self.lower_construction(node, construction)
        callee = self.resolve_callee(node)
        # A call whose callee is the RESULT of a call. The inner call is part
        # of the program: Python evaluates the callee before the arguments,
        # and the inner call is what produces the value the outer call is made
        # on. Leaving it out means the TAC does not represent the program --
        # the inner call's side effects are gone, and so is everything the
        # inner call said about the value it produced.
        if isinstance(node.func, ast.Call):
            self.lower_call(node.func)
        arguments = []
        for argument in node.args:
            arguments.append(self.lower_argument(argument))
        # The arguments that were passed BY NAME. A keyword argument's VALUE is what the
        # argument list carries -- the list is positional -- so without the name it is lost, and
        # a consumer that wants to know what an argument meant (whether a flag was on, say)
        # cannot tell one keyword from the next. The name travels with the same operand the
        # argument list carries, so the two views of the call agree on what was passed.
        named_args = []
        for keyword in node.keywords:
            value = self.lower_argument(keyword.value)
            arguments.append(value)
            if keyword.arg is not None:
                named_args.append({"name": keyword.arg, "value": value})
        if node.keywords:
            self.report(
                Problem.SOURCE_LOWERED,
                node,
                "a keyword argument is passed as a positional one, so the arguments' order is "
                "not the order the callee sees",
            )
        leading = []
        for name in callee.get("leading") or []:
            leading.append(self.capture_value(name, node))
        args = [callee["receiver"]] + leading + arguments
        result_type = self.tac_type_of_name(self.return_type_of_callee(callee))
        dest = self.state.new_temp(result_type)
        kind = Kind.CALL if callee["resolved"] else Kind.UNINTERPRETED
        if not callee["resolved"]:
            self.report(
                Problem.SOURCE_LOWERED,
                node,
                "the callee could not be resolved, so the call is modelled as a black box: %s"
                % callee["reason"],
            )
        instruction = {
            "kind": kind,
            "dest": dest,
            "calleeSig": "%s.%s/%d" % (callee["owner"], callee["method"], callee["arity"]),
            "args": args,
            **({"namedArgs": named_args} if named_args else {}),
            **self.position(node),
        }
        constructed = self.constructed_type_of(callee, result_type)
        if constructed is not None:
            # The call MADE an object of this type. The engine has to be told
            # so: an object is made, and an object is not the absent value a
            # caller has to doubt -- and a call looks the same whatever it made.
            instruction["ctorType"] = constructed
        self.emit(instruction)
        return dest

    def constructed_type_of(self, callee, result_type):
        """The class a call CONSTRUCTS, when the call is a construction.

        A call to a built-in TYPE makes an object: `dict()` makes a dictionary
        and `list()` makes a list. The object is MADE by the call, so it is
        not the absent value a caller has to doubt -- and the engine cannot
        work that out on its own, because a call looks the same whatever it
        made.

        Only a result that is a REFERENCE is one: a primitive cannot be
        absent, so there is nothing to say about it.

        @param callee the resolved callee
        @param result_type the type of the value the call produced
        @return the class the call constructed, or None when it constructed none
        """
        if callee.get("owner") != "builtins":
            return None
        method = callee.get("method")
        if method not in BUILTIN_TYPE_NAMES:
            return None
        if self.shadows_builtin(method):
            # The name belongs to the PROGRAM: a function of the module's own,
            # or a value of the scope being lowered. Either way the name alone
            # cannot say that the call is a call of the built-in -- and a value
            # of the program's own makes whatever it likes.
            return None
        if result_type.get("kind") not in (Type.ARRAY, Type.CLASS, Type.STRING):
            return None
        return {"kind": Type.CLASS, "name": "builtins." + method}

    def shadows_builtin(self, name):
        """Whether the PROGRAM binds this name, so the built-in is not the one meant.

        <p>Four ways the program can take a built-in's name. The module may
        declare a function or a class of that name, or bind the name to a value
        of its own; or the scope being lowered may bind it -- a local, a
        parameter, an import. Python decides the scope of a name when the
        function is compiled, so a local shadows the built-in for the WHOLE body.

        <p>Either way the call is a call of the program's own value, and what it
        returns and what it IS are the program's own business: the language's
        table of the built-in says nothing about it. So the table is not read for
        such a name, and the call is not NAMED after the built-in either.
        """
        if name in self.defined_functions or name in self.defined_classes:
            return True
        if name in self.module_value_names:
            return True
        if self.state is not None and name in self.state.shadowed_names:
            return True
        return False

    def return_type_of_callee(self, callee):
        """The type the callee returns, when the source says so.

        <p>Three sources, in the order they are trusted:
        <ul>
          <li>a BUILT-IN function: the language says what it returns;
          <li>a function of this module: the ``->`` annotation it declares;
          <li>a method of one of this module's classes: the ``->`` annotation
              it declares.
        </ul>
        <p>Anything else -- an imported function, a method of a class from
        another module -- has no return type the analysis can see here, and
        the call's destination stays untyped.
        """
        owner = callee.get("owner")
        method = callee.get("method")
        if owner == "builtins":
            if self.shadows_builtin(method):
                # The name belongs to the PROGRAM, so the language's table says
                # nothing about what this call returns. The table is a fact
                # about the built-in, and this call is not a call of it.
                return None
            return BUILTIN_RETURN_TYPES.get(method)
        if owner == self.module_name:
            definition = self.defined_functions.get(method)
            if definition is not None:
                return self.annotation_name(definition.returns)
        node = self.class_methods.get((owner, method))
        if node is not None:
            return self.annotation_name(node.returns)
        return None

    def return_type_of_call(self, node):
        """The type a call returns, when the callee declares one.

        <p>The callee DECLARES what it returns: a module function's ``->``
        annotation, or a method's. The declaration is the source's own
        statement about the result, and the result is what a variable bound to
        the call holds.

        <p><b>Why this is asked at all.</b> A session is very often made by a
        factory -- ``session = make_session()`` -- and the ORM's rules match
        on the owner's name. Without the declared return type the variable has
        no type, the call on it has no owner, and the rules never see it.

        <p><b>Why it does not resolve the callee.</b> The resolution lowers the
        receiver and reports what it could not make sense of, so it cannot be
        asked twice. This asks the same question and only the part of it this
        needs: which function or method is called.

        @param node the call
        @return the type's name, or None when nothing declares one
        """
        function = node.func
        if isinstance(function, ast.Name):
            definition = self.defined_functions.get(function.id)
            if definition is None:
                return None
            return self.annotation_name(definition.returns)
        if isinstance(function, ast.Attribute):
            owner = self.type_of_receiver(function.value)
            if owner is None:
                return None
            method = self.method_in_chain(owner, function.attr)
            if method is None:
                return None
            return self.annotation_name(method.returns)
        return None

    def method_in_chain(self, owner, method):
        """The method a class declares, or one a class it extends declares.

        <p>A class INHERITS its methods: ``class UserService(BaseService)``
        calls ``self.make_session()``, and ``BaseService`` is what declares
        it. The declaration is under the class that declares it, so a lookup
        that stopped at the subclass would find nothing -- and a call with no
        declared return type leaves its result untyped.

        @param owner the class the method is called on
        @param method the method's name
        @return the method's node, or None when nothing declares it
        """
        seen = set()
        current = owner
        while current and current not in seen:
            seen.add(current)
            node = self.class_methods.get((current.split(".")[-1], method))
            if node is None:
                node = self.class_methods.get((current, method))
            if node is not None:
                return node
            current = self.class_base_identities.get(current)
        return None

    def resolve_construction(self, node):
        """The class a call CONSTRUCTS, when the call constructs one.

        <p>Python has no ``new`` keyword: ``Store(x)`` and ``store(x)`` are
        spelled the same way, and only what the name resolves to tells them
        apart. A name this module DECLARES as a class is a construction; a
        name it declares as a function is a call. A name from an import is
        neither -- the import does not say which of the two it binds -- so it
        stays a call, because the catalogue's Python entries are written for
        calls.

        <p>The answer is a fact about the module's own declarations, so it is
        the same for every call of that name in the module -- UNLESS the scope
        being lowered binds the name to something of its own.
        """
        function = node.func
        if not isinstance(function, ast.Name):
            return None
        name = function.id
        if name not in self.defined_classes:
            # A CLASS METHOD's `cls` IS the class, so a call on it constructs
            # one and not a method.
            state = self.state
            if (
                state is not None
                and state.class_receiver == name
                and state.enclosing_class
            ):
                return self.class_path_of(state.enclosing_class)
            return None
        if name in self.defined_functions:
            # The module declares both a class and a function under this
            # name, so the name alone cannot say which one the call means.
            return None
        if name in self.state.shadowed_names:
            # The scope being lowered binds this name to a value of its own --
            # a local, a parameter, an import. Python decides the scope of a
            # name when the function is compiled, so the local shadows the
            # class for the WHOLE body, and the call is a call of a value
            # and not a construction of the class.
            return None
        return name

    def lower_construction(self, node, class_name):
        """A construction: a NEW whose callee key names the constructor.

        <p>The key is ``<Class>.<init>/<arity>``. The ``<init>`` part is
        what the JVM, TypeScript, ArkTS, C# and PHP front ends all use for
        a construction, so a catalogue entry written for one of them can
        match a Python construction too -- the catalogue has no Python
        constructor entries yet, and this is the shape they will have to
        use when it gets them.

        <p>The owner is the class itself: the constructor is lowered as
        ``<Class>.<init>``, so this is the key that reaches the
        constructor's body.

        <p>The arity counts the POSITIONAL arguments only, which is what the
        catalogue's Python entries are written against: ``dict(a=x)`` is
        ``builtins.dict/0`` and ``dict(x)`` is ``builtins.dict/1``. The
        keyword argument is still lowered into the argument list, because
        that is where the tainted value lands.
        """
        arguments = []
        for argument in node.args:
            arguments.append(self.lower_argument(argument))
        for keyword in node.keywords:
            arguments.append(self.lower_argument(keyword.value))
        if node.keywords:
            self.report(
                Problem.SOURCE_LOWERED,
                node,
                "a keyword argument is passed as a positional one, so the arguments' order is "
                "not the order the callee sees",
            )
        dest = self.state.new_temp(self.tac_type_of_name(class_name))
        self.emit(
            {
                "kind": Kind.NEW,
                "dest": dest,
                # The key names the CONSTRUCTOR: the constructor is lowered
                # as `<Class>.<init>`, so this is the name that reaches it.
                "calleeSig": "%s.<init>/%d" % (class_name, self.constructor_arity(class_name, node)),
                "ctorType": self.tac_type_of_name(class_name),
                "args": arguments,
                "argCount": self.passed_arity(node),
                **self.position(node),
            }
        )
        return dest

    def constructor_arity(self, class_name, node):
        """The arity of a construction.

        The constructor's DECLARED parameters when the module declares the
        constructor, and the number of arguments passed otherwise.
        """
        definition = self.class_methods.get((class_name, "__init__"))
        if definition is not None:
            return self.declared_arity(definition)
        return self.passed_arity(node)

    def lower_argument(self, node):
        """One argument of a call.

        A starred argument is unpacked by the callee, and the TAC has no
        way to say that, so the value is passed as one argument and the
        difference is reported.
        """
        if isinstance(node, ast.Starred):
            self.report(
                Problem.SOURCE_LOWERED,
                node,
                "a starred argument is unpacked by the callee, and the TAC has no way to say "
                "that, so the value is passed as one argument",
            )
            return self.lower_expression(node.value)
        return self.lower_expression(node)

    def capture_value(self, name, node):
        """The value a capture carries into the closure.

        <p>A capture is a name the scope around the closure binds. When that
        scope holds the name in a SLOT -- which a ``nonlocal`` somewhere
        makes it -- the value that goes into the closure is the slot's
        value, and the slot is where the closure's own write lands.
        """
        slot = self.state.own_slots.get(name) if self.state is not None else None
        if slot is None:
            return var_op(name, self.tac_type_of_variable(name))
        return self.read_slot(slot, name, node)

    def resolve_callee(self, node):
        """The callee of a call: its owner, its name and its arity.

        Python resolves a call by NAME, and the name is what the sink
        catalogue matches on. So the imports are read: ``os.system(cmd)`` and
        ``from os import system; system(cmd)`` are the same function and
        must produce the same callee signature.
        """
        function = node.func
        if isinstance(function, ast.Name):
            return self.resolve_free_function(function, node)
        if isinstance(function, ast.Attribute):
            return self.resolve_method(function, node)
        if isinstance(function, ast.Call):
            return self.resolve_call_of_call(function, node)
        return {
            "owner": UNKNOWN_OWNER,
            "method": "<call>",
            "receiver": const_op(Const.STRING, UNKNOWN_OWNER),
            "arity": self.passed_arity(node),
            "resolved": False,
            "reason": "the callee is not a name",
        }

    def resolve_call_of_call(self, function, node):
        """The callee of a call whose callee is the RESULT of a call.

        <p>The TAC has no instruction for "call the value a call produced", so
        the call is named after the value the inner call produced. A model
        factory produces a CLASS, and the class is called by the name the
        factory gave it: ``create_model('_InputModel', ...)`` builds the class
        ``_InputModel``, and calling it is a call on that class. Naming it is
        what makes the two calls connectable -- a consumer that knows which
        model was built can tell which value the call is about.

        <p>Any other factory produces a value the TAC cannot name, so the call
        keeps the black-box name.
        """
        inner = self.resolve_callee(function)
        name = self.model_name_of(function, inner)
        if name is not None:
            return {
                "owner": inner["owner"],
                "method": name,
                "receiver": const_op(Const.STRING, inner["owner"]),
                "arity": self.passed_arity(node),
                "resolved": False,
                "reason": "the callee is the model the inner call built",
            }
        return {
            "owner": UNKNOWN_OWNER,
            "method": "<call>",
            "receiver": const_op(Const.STRING, UNKNOWN_OWNER),
            "arity": self.passed_arity(node),
            "resolved": False,
            "reason": "the callee is not a name",
        }

    def model_name_of(self, function, inner):
        """The name of the model a factory call built, when it built one.

        <p>A model factory takes the model's name as its first argument, and
        the class it returns is called by that name. A factory whose first
        argument is not a literal names nothing a consumer could connect the
        two calls with, so it names no model.
        """
        if inner["method"] != "create_model":
            return None
        if not function.args:
            return None
        first = function.args[0]
        if not isinstance(first, ast.Constant) or not isinstance(first.value, str):
            return None
        return first.value

    def passed_arity(self, node):
        """The number of POSITIONAL arguments a call passes.

        A keyword argument is not a positional one: the callee takes it by
        name, so it does not occupy a position. And a Python API's arity is
        the number of parameters it takes positionally -- ``subprocess.run``
        takes one, whatever else it accepts by keyword.
        """
        return len(node.args)

    def resolve_free_function(self, function, node):
        """A call of a name: a function of the module, or of an import."""
        name = function.id
        qualified = self.imported_names.get(name)
        if qualified and "." in qualified:
            owner, method = qualified.rsplit(".", 1)
            return {
                "owner": owner,
                "method": method,
                "receiver": const_op(Const.STRING, owner),
                # An imported function's declared parameters are not visible
                # here, so the arity is the number of arguments passed.
                "arity": self.passed_arity(node),
                "resolved": True,
                "reason": None,
            }
        if name in BUILTIN_NAMES and not self.shadows_builtin(name):
            # The PROGRAM may take a built-in's name for its own -- a function
            # called `eval`, a local called `input` -- and then the name means
            # the program's own value and not the built-in. Naming the call
            # after the built-in would say it is the built-in, and the sink and
            # the source catalogues read that name: the program's own function
            # would be reported as a code-injection sink, and the program's own
            # `input()` as where the user's input comes from. So the program is
            # asked who owns the name first.
            return {
                "owner": "builtins",
                "method": name,
                "receiver": const_op(Const.STRING, "builtins"),
                "arity": self.passed_arity(node),
                "resolved": True,
                "reason": None,
            }
        closure = self.state.lambda_by_var.get(name) if self.state is not None else None
        if closure is not None:
            # The variable holds a closure of THIS function, so the values it
            # captured are in scope here and the call passes them. The
            # closure OBJECT is the receiver: it is the value the name holds.
            return {
                "owner": self.module_name,
                "method": closure["name"],
                "receiver": closure.get("object") or const_op(Const.STRING, self.module_name),
                "arity": closure["arity"],
                "resolved": True,
                "reason": None,
                "leading": closure["captures"],
            }
        definition = self.defined_functions.get(name)
        if definition is not None:
            captures = self.function_captures.get(definition, [])
            if captures and not self.can_pass_captures(definition):
                # The closure is called from outside the scope that made
                # it, so the values it captured are not here to pass. The
                # call becomes a black box: the engine keeps the taint of
                # the arguments, and the body of the closure is analysed
                # on its own.
                return {
                    "owner": UNKNOWN_OWNER,
                    "method": name,
                    "receiver": const_op(Const.STRING, UNKNOWN_OWNER),
                    "arity": self.passed_arity(node),
                    "resolved": False,
                    "reason": (
                        "this closure is called from outside the scope that created it, so the "
                        "values it captured cannot be passed to it"
                    ),
                }
            return {
                "owner": self.module_name,
                "method": name,
                "receiver": const_op(Const.STRING, self.module_name),
                "arity": len(captures) + self.declared_arity(definition),
                "resolved": True,
                "reason": None,
                "leading": captures,
            }
        if name in self.imported_modules:
            reason = "this name is a module, so calling it could not be resolved"
        elif name in BUILTIN_NAMES:
            reason = (
                "the program binds this name, so the call is a call of the program's own"
                " value and not of the built-in of that name"
            )
        else:
            reason = (
                "the name is neither a builtin, nor an import, nor a function of this module"
            )
        return {
            "owner": UNKNOWN_OWNER,
            "method": name,
            "receiver": const_op(Const.STRING, UNKNOWN_OWNER),
            "arity": self.passed_arity(node),
            "resolved": False,
            "reason": reason,
        }

    def resolve_method(self, function, node):
        """A call of an attribute: a method, or a function of a module."""
        method = function.attr
        owner = self.owner_of_dotted(self.dotted_name(function.value))
        if owner is not None:
            return {
                "owner": owner,
                "method": method,
                "receiver": const_op(Const.STRING, owner),
                "arity": self.arity_of_name(owner, method, node),
                "resolved": True,
                "reason": None,
            }
        # A call on a CLASS of this module: the owner is that class, and the
        # receiver is the class object. A class is not an instance, so the
        # receiver slot must not hold one -- and an owner that is known must
        # not be a placeholder.
        class_name = self.class_of_receiver(function.value)
        if class_name is not None:
            return {
                "owner": class_name,
                "method": method,
                "receiver": self.class_object_of(class_name),
                "arity": self.arity_of_name(class_name, method, node),
                "resolved": True,
                "reason": None,
            }
        receiver = self.lower_expression(function.value)
        receiver_type = self.type_of_receiver(function.value)
        if receiver_type is None:
            return {
                "owner": UNKNOWN_OWNER,
                "method": method,
                "receiver": receiver,
                "arity": self.passed_arity(node),
                "resolved": False,
                "reason": (
                    "the receiver's type could not be resolved, so the callee's owner is unknown"
                ),
            }
        return {
            "owner": receiver_type,
            "method": method,
            "receiver": receiver,
            "arity": self.arity_of_name(receiver_type, method, node),
            "resolved": True,
            "reason": None,
        }

    def owner_of_dotted(self, dotted):
        """The module a dotted name names, or None.

        ``import os`` makes ``os`` a module; ``import numpy as np`` makes
        ``np`` one, and the module it names is ``numpy``. The owner of a
        call is that module, with the path that follows it.
        """
        if not dotted:
            return None
        parts = dotted.split(".")
        for count in range(len(parts), 0, -1):
            prefix = ".".join(parts[:count])
            module = self.imported_modules.get(prefix)
            if module is not None:
                suffix = ".".join(parts[count:])
                return "%s.%s" % (module, suffix) if suffix else module
        return None

    def dotted_name(self, node):
        """The dotted name of a name or of an attribute chain."""
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            base = self.dotted_name(node.value)
            if base is None:
                return None
            return "%s.%s" % (base, node.attr)
        return None

    def type_of_receiver(self, node):
        """The type of a receiver, when the source says so.

        <p><b>Why a CONSTRUCTION names a type.</b> A construction says what it
        builds: ``Child()`` is a ``Child``, so a call on it is a call on that
        class. The variable case was already answered -- ``child = Child()``
        gives ``child`` the type ``Child`` -- and the attribute case too. Only
        the construction was left out, so the receiver of ``Child().run()``
        had no type, the call had no owner, and the call key addressed every
        method of that name in every class: a key the catalogue cannot claim
        and the summary cache cannot resolve. The method was there all the
        time; the call simply did not name it.
        """
        if isinstance(node, ast.Name):
            return self.state.types.get(node.id)
        if isinstance(node, ast.Attribute):
            return self.type_of_attribute(node)
        if isinstance(node, ast.Call):
            constructed = self.constructed_class_name(node)
            if constructed is not None:
                return constructed
            return self.builtin_result_type_name(node)
        return None

    def builtin_result_type_name(self, node):
        """The type a call of a BUILT-IN function hands back, when the language says.

        <p><b>Why the receiver's type matters here.</b> The owner of a method call
        is the type of the receiver, and the receiver is often a call: ``input().strip()``.
        Without the type the call had no owner at all, and its key became the
        placeholder ``<unknown>.strip/0`` -- a key no catalogue may claim and the
        summary cache cannot resolve, because a key without an owner addresses
        every method of that name in every class.

        <p><b>Why the language's table and not the lowering.</b> The table says
        what a built-in function returns whatever the argument is: ``input()`` is a
        str and ``len()`` is an int. A name the PROGRAM binds is not a call of that
        built-in, so the table says nothing about it and the type stays unknown.
        """
        function = node.func
        if not isinstance(function, ast.Name):
            return None
        name = function.id
        if name not in BUILTIN_NAMES:
            return None
        if self.shadows_builtin(name):
            return None
        return BUILTIN_RETURN_TYPES.get(name)

    def type_of_attribute(self, node):
        """The type of an attribute, when the class body says so.

        <p>An attribute's type is written in the class that owns it: the
        constructor's parameter annotation, or the attribute's own annotation.
        The owner of the class is what the attribute is looked up under, so the
        two classes of the same name do not share their attributes.

        <p><b>Why the lookup walks the base classes.</b> A class that extends
        another INHERITS its attributes: ``class UserService(BaseService)``
        reads ``self.session``, and ``BaseService`` is what declares it. The
        attribute is not in the subclass's own body, so a lookup that stopped
        at the class would find nothing -- and a receiver with no type is a
        call with no owner.

        <p><b>Why this is the last resort of the owner.</b> The receiver's type
        is what a call's owner is named after, and a framework's class -- a
        ``Session``, an ``EntityManager`` -- is usually not in the program at
        all. Without the attribute's type the call carries no owner, and a call
        key without an owner addresses every method of that name in every
        class: the catalogue cannot claim it.
        """
        base_type = self.type_of_receiver(node.value)
        if base_type is None:
            return None
        return self.attribute_type_in_chain(base_type, node.attr)

    def attribute_type_in_chain(self, identity, attribute):
        """The type of an attribute, in the class or in a class it extends.

        <p>The chain is walked in the order Python resolves it: the class
        itself first, then the class it extends, and so on. A class that
        redeclares an attribute of its base shadows the base's.

        @param identity the class the attribute is read on
        @param attribute the attribute's name
        @return the type, or None when nothing says what it is
        """
        seen = set()
        current = identity
        while current and current not in seen:
            seen.add(current)
            found = self.attribute_types.get((current, attribute))
            if found:
                return found
            current = self.class_base_identities.get(current)
        return None

    def base_identity_of(self, node, outer_class):
        """The identity of the class this one extends, when the source names one.

        <p>The base is written by the name the source gives it -- a name, or a
        dotted path -- and this table of the module's classes is what turns
        that name into the identity the attribute table is keyed by. A base
        the module does not declare -- a framework's base class -- names no
        identity, and the chain simply stops there.

        @param node the class declaration
        @param outer_class the path of the class this one is written inside
        @return the base class's identity, or None
        """
        for base in node.bases or ():
            path = self.dotted_name(base)
            if not path:
                continue
            if outer_class:
                nested = self.class_identities.get("%s.%s" % (outer_class, path))
                if nested:
                    return nested
            found = self.class_identities.get(path)
            if found:
                return found
        return None

    def collect_attribute_types(self, node, identity):
        """The types the class's own attributes carry, when the source says so.

        <p>The class body is read BEFORE its methods are lowered, because a
        method's receiver is often one of the class's attributes, and the
        method is lowered before the constructor that fills the attribute in
        would have run.
        """
        # A construction names the class it builds, so it is read FIRST: an
        # annotation is more specific and overwrites it.
        self.collect_constructed_attribute_types(node, identity)
        for statement in node.body:
            if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if statement.name == "__init__":
                    self.collect_constructor_attribute_types(statement, identity)
            elif isinstance(statement, ast.AnnAssign):
                target = statement.target
                if isinstance(target, ast.Attribute) and self.is_self(target.value):
                    annotation = self.annotation_name(statement.annotation)
                    if annotation:
                        self.attribute_types[(identity, target.attr)] = annotation

    def collect_constructed_attribute_types(self, node, identity):
        """The types the class's own attributes carry, when a construction names them.

        <p>``self.factory = Factory()`` builds an instance of a class the
        module declares, and that IS the attribute's type. The construction
        names the class, so the source says it -- without an annotation.

        <p>The assignment is read out of the METHODS, because that is where an
        attribute is filled in: the class body only holds the declarations.
        """
        for statement in node.body:
            if not isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for inner in ast.walk(statement):
                if not isinstance(inner, ast.Assign):
                    continue
                for target in inner.targets:
                    if not (
                        isinstance(target, ast.Attribute) and self.is_self(target.value)
                    ):
                        continue
                    name = self.constructed_class_name(inner.value)
                    if name:
                        self.attribute_types[(identity, target.attr)] = name

    def constructed_class_name(self, value):
        """The class a construction builds, when the module declares it.

        <p>A class from another module names nothing this sidecar knows, so it
        is not a type: the attribute stays untyped, and the call on it stays
        without an owner.
        """
        if not isinstance(value, ast.Call):
            return None
        function = value.func
        if isinstance(function, ast.Name) and function.id in self.defined_classes:
            return function.id
        if isinstance(function, ast.Attribute) and function.attr in self.defined_classes:
            return function.attr
        return None

    def collect_constructor_attribute_types(self, node, identity):
        """The attribute types the constructor's parameters carry.

        <p>``self.session = session`` in a constructor whose ``session``
        parameter is annotated says what the attribute is. The annotation is
        the source's own statement about the type; the assignment alone says
        nothing.
        """
        parameters = {}
        for argument in node.args.args:
            annotation = self.annotation_name(argument.annotation)
            if annotation:
                parameters[argument.arg] = annotation
        if not parameters:
            return
        for statement in ast.walk(node):
            if not isinstance(statement, ast.Assign):
                continue
            for target in statement.targets:
                if not (
                    isinstance(target, ast.Attribute) and self.is_self(target.value)
                ):
                    continue
                value = statement.value
                if not isinstance(value, ast.Name):
                    continue
                declared = parameters.get(value.id)
                if declared:
                    self.attribute_types[(identity, target.attr)] = declared

    def is_self(self, node):
        """Is this expression the ``self`` of the method it is written in?"""
        return isinstance(node, ast.Name) and node.id == "self"

    def class_of_receiver(self, node):
        """The class a receiver names, when it names one.

        <p>A receiver names a class when it is a class this module declares,
        or when it is the CLASS parameter of the class method it is written
        in. A class is not an instance, so the receiver slot of a call on it
        holds the class object.
        """
        if not isinstance(node, ast.Name):
            return None
        name = node.id
        state = self.state
        if state is not None and state.class_receiver == name and state.enclosing_class:
            return self.class_path_of(state.enclosing_class)
        if name in self.defined_classes:
            if state is not None and name in state.shadowed_names:
                # The scope binds the name to a value of its own, so the name
                # does not mean the class here.
                return None
            return name
        return None

    def arity_of_name(self, owner, method, node):
        """The arity of a call.

        The arity counts the DECLARED parameters of a function the module
        declares, because that is the signature the sink catalogue matches
        on. A function from elsewhere has no declared parameters the
        analysis can see, so the arity is the number of positional
        arguments the call passes.

        The declaration is looked up by the CLASS that declares the method
        and the method's NAME: two classes may declare a method of the
        same name, and the arity of one is not the arity of the other. The
        name alone is the fallback, and the difference is recorded.
        """
        if owner is not None:
            definition = self.class_methods.get((owner, method))
            if definition is not None:
                return self.declared_arity(definition)
        definition = self.defined_methods.get(method)
        if definition is None:
            definition = self.defined_functions.get(method)
        if definition is not None:
            return self.declared_arity(definition)
        return self.passed_arity(node)

    def declared_arity(self, definition):
        """The declared parameters of a function, without the receiver.

        The receiver is not one of them: a method with one parameter is
        ``UserStore.find/1``, with the receiver at ``args[0]``.

        A STATIC method has no receiver at all, so its parameters are all
        the user's: ``@staticmethod def s(a)`` is ``K.stat/1``. Counting the
        receiver there made every call of a static method unresolvable.
        """
        count = len(self.parameters_of(definition))
        if self.has_receiver(definition):
            count -= 1
        return max(count, 0)

    # ---- helpers --------------------------------------------------------------------------

    def label_ref(self, name, kind, scope_id):
        """A label reference: what a label IS, and how deep it is.

        The engine tells a loop's end from a loop's body end by their kind,
        and a jump is checked against its target by their scope.
        """
        return {"name": name, "kind": kind, "scopeId": scope_id}

    def label_ref_of(self, name):
        """The label reference of a label this function knows."""
        kind = self.state.label_kinds.get(name) or LabelKind.BLOCK
        scope_id = self.state.label_scopes.get(name)
        if scope_id is None:
            scope_id = self.state.scope_counter
        return self.label_ref(name, kind, scope_id)

    def remember_label(self, name, kind, scope_id):
        """Remember what a label IS, so that a jump to it can say so too."""
        self.state.label_kinds[name] = kind
        self.state.label_scopes[name] = scope_id

    def emit_label(self, name, kind, node):
        """Emit a label."""
        scope_id = self.state.scope_counter
        self.remember_label(name, kind, scope_id)
        self.emit(
            {
                "kind": Kind.LABEL,
                "label": name,
                "labelRef": self.label_ref(name, kind, scope_id),
                **self.position(node),
            }
        )

    def emit_jump(self, name, node, effect=None):
        """Emit a jump.

        The EFFECT says what the jump does to the execution: a SUSPEND jump
        is where a generator's execution LEAVES the function, and the label it
        names is where the execution continues when the driver asks for the
        next value.
        """
        instruction = {
            "kind": Kind.JUMP,
            "label": name,
            "labelRef": self.label_ref_of(name),
            **self.position(node),
        }
        if effect:
            instruction["effect"] = effect
        self.emit(instruction)

    def emit_branch(self, condition, true_label, false_label, guard, node):
        """Emit a branch.

        The guard is the STRUCTURED condition: it says what the branch
        tests, and the engine turns it into a path condition. A branch with
        no guard tells the solver nothing, which is the same as not having
        lowered the condition at all.
        """
        self.emit(
            {
                "kind": Kind.BRANCH,
                "lhs1": condition,
                "trueLabel": true_label,
                "falseLabel": false_label,
                "guard": guard,
                "labelRef": self.label_ref(
                    true_label, LabelKind.BLOCK, self.state.scope_counter
                ),
                **self.position(node),
            }
        )

    def lower_condition(self, node):
        """Lower a condition, and say what it tests.

        A comparison is a Compare guard and everything else is a Truthiness
        guard: the condition is true when the value is, and the engine's
        language rules say what "is" means.

        The guard is never a guess: it says what the SOURCE says.
        """
        if node is None:
            return {
                "operand": const_op(Const.BOOL, "true"),
                "guard": {"kind": Guard.ALWAYS, "value": True},
            }
        if isinstance(node, ast.Constant) and isinstance(node.value, bool):
            value = bool(node.value)
            return {
                "operand": const_op(Const.BOOL, "true" if value else "false"),
                "guard": {"kind": Guard.ALWAYS, "value": value},
            }
        if (
            isinstance(node, ast.Compare)
            and len(node.ops) == 1
            and len(node.comparators) == 1
        ):
            operator = COMPARISON_OPERATORS.get(type(node.ops[0]))
            if operator is not None:
                left = self.lower_expression(node.left)
                right = self.lower_expression(node.comparators[0])
                dest = self.state.new_temp(Type.BOOLEAN)
                self.emit(
                    {
                        "kind": Kind.BINOP,
                        "dest": dest,
                        "lhs1": left,
                        "lhs2": right,
                        "binop": operator,
                        **self.position(node),
                    }
                )
                return {
                    "operand": dest,
                    "guard": {"kind": Guard.COMPARE, "lhs": left, "op": operator, "rhs": right},
                }
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            operand = self.lower_expression(node.operand)
            dest = self.state.new_temp(Type.BOOLEAN)
            self.emit(
                {
                    "kind": Kind.UNARYOP,
                    "dest": dest,
                    "lhs1": operand,
                    "unop": "NOT",
                    **self.position(node),
                }
            )
            return {
                "operand": dest,
                "guard": {"kind": Guard.TRUTHINESS, "operand": operand, "sense": "FALSE"},
            }
        operand = self.lower_expression(node)
        return {
            "operand": operand,
            "guard": {"kind": Guard.TRUTHINESS, "operand": operand, "sense": "TRUE"},
        }

    def annotate(self, state, node, channel):
        """Record the decorators a declaration carries.

        A decorator is what the decorated thing BECOMES, so its name is
        what a rule matches on. The IR has four channels for it, and the
        arguments go into ``annotationValues`` so that a rule can match on
        the value and not only on the name.
        """
        for decorator in getattr(node, "decorator_list", None) or ():
            name = self.decorator_name(decorator)
            if not name:
                continue
            target = state.__dict__.get("%s_annotations" % channel)
            if target is not None:
                target.append(name)
            values = []
            if isinstance(decorator, ast.Call):
                for argument in decorator.args:
                    values.append(self.argument_value_text(argument))
                for keyword in decorator.keywords:
                    values.append(self.argument_value_text(keyword.value))
            existing = state.annotation_values.get(name) or []
            state.annotation_values[name] = existing + values

    def argument_value_text(self, node):
        """The text of a constant argument."""
        if isinstance(node, ast.Constant):
            return str(node.value)
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            return node.attr
        return ""

    def decorator_name(self, decorator):
        """The name a decorator carries.

        ``@app.route("/x")`` is a decorator named ``route``, and
        ``@dataclass`` is one named ``dataclass``.
        """
        if isinstance(decorator, ast.Name):
            return decorator.id
        if isinstance(decorator, ast.Attribute):
            return decorator.attr
        if isinstance(decorator, ast.Call):
            return self.decorator_name(decorator.func)
        return None

    def decorator_owner(self, decorator):
        """The owner a decorator's callee key carries.

        A decorator that is a plain name belongs to the module the file is
        in; one that is an attribute belongs to whatever its receiver is.
        """
        target = decorator.func if isinstance(decorator, ast.Call) else decorator
        if isinstance(target, ast.Name):
            return self.module_name
        if isinstance(target, ast.Attribute):
            owner = self.owner_of_dotted(self.dotted_name(target.value))
            if owner is not None:
                return owner
            return UNKNOWN_OWNER
        return UNKNOWN_OWNER

    def receiver_kind(self, definition):
        """What a function's implicit receiver is.

        A method has one -- the INSTANCE -- except a static method, which
        is called on the class and not on an instance, and a class method,
        whose receiver is the CLASS.

        The rule matters because the receiver is ``args[0]``: a static
        method that is given an instance as its receiver can never be
        called correctly.
        """
        if id(definition) not in self.method_nodes:
            return None
        for decorator in getattr(definition, "decorator_list", None) or ():
            name = self.decorator_name(decorator)
            if name == "staticmethod":
                return None
            if name == "classmethod":
                return "class"
        return "instance"

    def has_receiver(self, definition):
        """Whether a function has an implicit receiver."""
        return self.receiver_kind(definition) is not None

    def emit(self, instruction):
        """Add one instruction to the current function."""
        self.state.instructions.append(instruction)
        return instruction

    def declare_local(self, variable):
        """Declare a local, once."""
        if not variable or not variable.get("name"):
            return
        for local in self.state.locals:
            if local.get("name") == variable["name"]:
                return
        self.state.locals.append(variable)

    def guard(self, node, body):
        """Lower one statement or function, reporting anything that goes wrong.

        The lowering of ONE function must not take the whole file down, and
        it must not be silent either. A construct the translator does not
        understand is a problem on that function -- the function's
        precision is downgraded and the reader is told what went wrong.

        So the failure is caught here and REPORTED. It is deliberately not
        swallowed: a function that was only half lowered looks exactly like
        a function that was lowered whole, and the difference is a finding.
        """
        try:
            body()
        except Exception as exc:  # noqa: BLE001 - the point is to report it
            self.report(
                Problem.SOURCE_LOWERED,
                node,
                "this could not be lowered completely: %s" % exc,
                DropImpact.SEMANTICS,
            )

    def emit_havoc(self, node):
        """A value the translator could not lower.

        HAVOC says "this value is unknown". It is neither tainted nor
        clean, and the checkers read it as unknown rather than as safe.
        """
        dest = self.state.new_temp({"kind": Type.UNKNOWN})
        self.emit({"kind": Kind.HAVOC, "dest": dest, **self.position(node)})
        return dest

    def report(self, kind, node, message, impact=None):
        """Report a problem on the current function.

        The same problem in the same function is reported ONCE, with the
        number of times it happened: a file with fifty calls to a name the
        analysis cannot resolve has one problem, not fifty.

        A problem is also a DROP. The problem is what the reader is told;
        the drop is what the engine derives the function's precision from,
        and what says HOW MUCH was lost. A construct that was not understood
        at all costs the function its semantics; one that was understood but
        whose shape is not expressible costs it only its shape.
        """
        key = (kind, message)
        entry = self.state.problem_counts.get(key)
        if entry is not None:
            entry["count"] += 1
        else:
            problem = {
                "kind": kind,
                "message": message,
                "nodeClass": type(node).__name__ if node is not None else None,
            }
            problem.update(self.position(node))
            self.state.problem_counts[key] = {"problem": problem, "count": 1}
            self.state.problems.append(problem)
        self.emit_drop(
            construct_of(kind, node),
            message,
            impact or impact_of_problem(kind),
            node,
        )

    def emit_drop(self, construct, detail, impact, node=None):
        """Record a drop: something this translator could not lower, and
        what it cost.

        This is the ONE exit for a degradation. Every place that gives up on
        a construct comes through here, so that "what did this translator
        not understand" has exactly one answer and the engine's precision is
        derived from the same record the reader sees.

        The drops are deduped by WHERE they happened, not only by what they
        say: two different calls of an unresolvable name are two different
        places the analysis is blind at, and the reader is told about both.
        """
        position = self.position(node)
        node_class = type(node).__name__ if node is not None else None
        key = (
            construct,
            detail,
            impact,
            node_class,
            position["line"],
            position["column"],
        )
        entry = self.state.drop_counts.get(key)
        if entry is not None:
            entry["count"] += 1
            return
        self.state.drop_counts[key] = {"count": 1}
        self.state.drops.append(
            {
                "construct": construct,
                "detail": detail,
                "impact": impact,
                "line": position["line"],
                "column": position["column"],
                "scope": "FUNCTION",
            }
        )

    def position(self, node):
        """The node's one-based line and column."""
        if node is None:
            return {"line": -1, "column": -1}
        line = getattr(node, "lineno", -1)
        column = getattr(node, "col_offset", -1)
        return {"line": line if line else -1, "column": column + 1 if column >= 0 else -1}

    def annotation_name(self, node):
        """The name an annotation gives, or None."""
        if node is None:
            return None
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            return node.attr
        if isinstance(node, ast.Subscript):
            return self.annotation_name(node.value)
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, ast.Constant) and node.value is None:
            return "None"
        return None

    def exception_type_name(self, node):
        """The name of the exception a handler catches.

        A handler that catches several types names them in a tuple; the
        first one is the one the label carries.
        """
        if node is None:
            # A bare `except` catches everything.
            return "Exception"
        if isinstance(node, ast.Tuple) and node.elts:
            return self.exception_type_name(node.elts[0])
        return self.annotation_name(node) or "Exception"

    def tac_type_of_annotation(self, node):
        """The TAC type of an annotation."""
        return self.tac_type_of_name(self.annotation_name(node))

    def tac_type_of_variable(self, name):
        """The TAC type of a variable, when the function inferred one."""
        if name is None or self.state is None:
            return {"kind": Type.UNKNOWN}
        return self.tac_type_of_name(self.state.types.get(name))

    def type_of_expression(self, node):
        """The type of an expression, when the source says so."""
        if isinstance(node, ast.Name):
            return self.state.types.get(node.id)
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in self.defined_classes:
                return node.func.id
            return self.return_type_of_call(node)
        return None

    def tac_type_of_expression(self, node):
        """The TAC type of an expression."""
        if isinstance(node, ast.Name):
            return self.tac_type_of_variable(node.id)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            if node.func.id in self.defined_classes:
                return self.tac_type_of_name(node.func.id)
        return {"kind": Type.UNKNOWN}

    def tac_type_of_name(self, name):
        """The TAC type of a Python type name."""
        if not name:
            return {"kind": Type.UNKNOWN}
        simple = name.split(".")[-1]
        if simple == "int":
            return {"kind": Type.INT}
        if simple == "str":
            return {"kind": Type.STRING}
        if simple == "bool":
            return {"kind": Type.BOOLEAN}
        if simple == "float":
            return {"kind": Type.DOUBLE}
        if simple == "bytes":
            return {"kind": Type.STRING}
        if simple in ("None", "NoneType"):
            return {"kind": Type.NULL}
        if simple in ("list", "tuple"):
            return {"kind": Type.ARRAY, "component": {"kind": Type.UNKNOWN}}
        # A DICTIONARY is not in that list on purpose. A dict is a MAPPING and
        # not a SEQUENCE: its subscript names an ENTRY and not a POSITION, so
        # there is no index that can leave anything. The TAC has no MAPPING
        # kind, and adding one would mean changing the wire protocol and every
        # side car, so a dict is a CLASS -- which is what it IS: a reference to
        # an object, and not an array.
        #
        # A SET is not in that list either, and for a stronger reason than a
        # dictionary is: a set has no __getitem__ at all, so `s[0]` is a
        # TypeError and not an index that can leave anything. A set is an
        # object too -- a reference to one -- so it carries the same kind.
        return {"kind": Type.CLASS, "name": name}
