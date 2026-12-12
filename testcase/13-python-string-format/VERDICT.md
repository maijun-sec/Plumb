**The question is whether Python's `%` is a formatting or a division.**

Python has two operators spelled `%`. One is the modulo of two numbers. The other is the
formatting of a format string: `"user: %s" % name` builds a string out of a format and a
value. The language tells them apart by the type of the LEFT operand -- a string on the left
makes it a formatting, a number makes it a modulo -- and the difference is not cosmetic.

The TAC has one operator for both, and the arithmetic one is the dangerous one: a modulo whose
divisor may be zero is a divide-by-zero. So a formatting that was lowered as a modulo reported
a divide-by-zero on a piece of code that cannot divide at all -- twice, because two rules ask
the question, one on the taint and one on the range.

The left operand is now asked what it is. A literal is known, an f-string is known, a call to
a builtin that returns a string is known, and a name is known when the scope saw it bound to
a string. A name the source says nothing about is NOT known, and the operator stays a modulo:
a number is the reading that is safe to report.

## What the measurement says

The formatting is silent, and the taint still reaches the sink through it -- the value the
format describes is still the value that is logged.

The modulo is still a division. The divisor comes from the environment, so it can be zero, and
the rule that says so still says so. That is the half that decides whether the fix silenced a
rule or taught it the difference.

The third case is the one that is still open, and it is not about the `%`: the divisor is
`int(os.environ.get('N'))`, and the taint of the environment value does not survive the call.
The range rule finds the division anyway -- the divisor is a number the program cannot bound
-- but the taint rule, whose claim is "the divisor is untrusted AND it may be zero", does not
fire, because the value that reaches the divisor is no longer known to be the environment's.
