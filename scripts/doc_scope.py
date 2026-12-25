# -*- coding: utf-8 -*-
"""What the product documentation is.

The repository's `docs/` tree holds three kinds of thing: the product
documentation a reader is meant to read, the evaluation corpus (the material
measured against an external corpus), and the design notes and the
measurement workbench.  All of them are documents, so all of them live
under `docs/`.

The gates, though, are about the PRODUCT documentation.  They read `docs/`
and they make claims about what the documentation says -- that it is
indexed, that its cross-references resolve, that its claims about the code
are true, that it is translated.  Those claims are about the product, and
the corpus's round reports and the design notes are not product
documentation:

  * the corpus has no translated copy, by design -- a translation of a
    measurement report would drift from the run that produced it;
  * the design notes are written in the language their authors wrote them
    in, and their section references point at each other across the set;
  * the workbench is a tool, and its README is its manual.

So the gates say what they read: this module is that sentence, written once.
"""
import pathlib

# The trees under `docs/` that are not the product documentation.
NOT_PRODUCT_DOCS = ("design", "juliet-coverage", "language-coverage")


def is_product_doc(path, docs_root):
    """Whether a document under `docs/` is product documentation.

    A path outside the documentation tree is not the product's business
    either way, so it is treated as product documentation: the caller
    asked about it.
    """
    try:
        rel = pathlib.Path(path).relative_to(docs_root)
    except ValueError:
        return True
    return not (rel.parts and rel.parts[0] in NOT_PRODUCT_DOCS)


def product_docs(docs_root, pattern="*.md"):
    """The product documents under `docs/`, in a stable order."""
    return [p for p in sorted(docs_root.rglob(pattern))
            if is_product_doc(p, docs_root)]
