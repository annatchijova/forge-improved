"""The receiver of a method is not external input.

Detectors that treat a function's parameters as untrusted origins took every
positional parameter, the receiver included, so `open(cls.DEFAULT)` and
`Parser.parse(self, fp)` read as untrusted input reaching a sink. Only the
two origin computations (security auditor flows and validate-at-the-boundary)
drop the receiver; checks that ask whether a name is local still see it.

Inter-procedural flows (a constructor argument stored on `self` and opened
in another method) are not modelled either way: a finding on `open(self.x)`
used to appear only because `self` itself counted as input.
"""
from __future__ import annotations

import ast

_ATTRIBUTE = "_forge_receiver"


def _is_staticmethod(function: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    return any(
        (isinstance(decorator, ast.Name) and decorator.id == "staticmethod")
        or (isinstance(decorator, ast.Attribute) and decorator.attr == "staticmethod")
        for decorator in function.decorator_list
    )


def mark_method_receivers(tree: ast.AST) -> None:
    """Record on each method node the name of its receiver parameter."""
    for node in ast.walk(tree):
        if not isinstance(node, ast.ClassDef):
            continue
        for statement in node.body:
            if not isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)) or _is_staticmethod(statement):
                continue
            positional = (*statement.args.posonlyargs, *statement.args.args)
            if positional:
                setattr(statement, _ATTRIBUTE, positional[0].arg)


def receiver_of(function: ast.AST) -> str | None:
    return getattr(function, _ATTRIBUTE, None)
