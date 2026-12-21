"""Check all integer inputs of the restricted export, not native code or AnTT.
Offline test dependency: z3-solver==4.16.0.0. Never load customer programs.
"""

import ast
import runpy
from pathlib import Path

import z3

ROOT = Path(__file__).resolve().parent


def expect(expr, env):
    if isinstance(expr, ast.Name) and expr.id in env:
        return env[expr.id]
    if isinstance(expr, ast.Constant) and type(expr.value) is int:
        return z3.IntVal(expr.value)
    if (
        isinstance(expr, ast.Compare)
        and len(expr.ops) == 1
        and isinstance(expr.ops[0], ast.Lt)
    ):
        return expect(expr.left, env) < expect(expr.comparators[0], env)
    raise ValueError("Unsupported comparison")


def symbolic(nodes, env):
    head, *tail = nodes
    if isinstance(head, ast.Return) and not tail:
        return expect(head.value, env)
    if isinstance(head, ast.If) and not head.orelse:
        return z3.If(
            expect(head.test, env), symbolic(head.body, env), symbolic(tail, env)
        )
    raise ValueError("Unsupported decision")


def check():
    export = runpy.run_path(str(ROOT / "export.py"))
    src = export["emit"]()
    if src != export["DEST"].read_text():
        raise RuntimeError("stale policy")
    decisions = [n for n in ast.parse(src).body if isinstance(n, ast.FunctionDef)]
    widths = {
        "price": [64, 64, 64],
        "delivery": [8, 8, 8, 8, 64, 64],
        "admit": [64, 64],
    }
    if [n.name for n in decisions] != list(widths):
        raise RuntimeError("unexpected policy")
    for fn in decisions:
        args = [v.arg for v in fn.args.args]
        env = {key: z3.Int(key) for key in args}
        oracle = z3.Solver()
        for value, width in zip(env.values(), widths[fn.name], strict=True):
            oracle.add(value >= 0, value < 2**width)
        result = symbolic(fn.body, env)
        if fn.name == "price":
            quote, cap, paid = env.values()
            conditions = [
                z3.And(quote <= cap, paid == quote),
                quote > cap,
                z3.And(quote <= cap, paid > quote),
                z3.And(quote <= cap, paid < quote),
            ]
        elif fn.name == "admit":
            size, used = env.values()
            ok = z3.And(size >= 1, size <= 10, used <= 99)
            conditions = [z3.Not(ok), ok]
        else:
            bill, risk, pending, bad, age, limit = env.values()
            flags = [bill != 0, risk != 0, pending != 0, bad != 0, age > limit]
            conditions = [z3.Not(z3.Or(*flags))] + [
                z3.And(f, *(z3.Not(x) for x in flags[:i])) for i, f in enumerate(flags)
            ]
        oracle.add(
            z3.Or(
                *[(result == i) != predicate for i, predicate in enumerate(conditions)]
            )
        )
        status = oracle.check()
        if status != z3.unsat:
            raise RuntimeError((fn.name, str(status)))
        print(fn.name, "no counterexample within declared integer ranges")


if __name__ == "__main__":
    check()
