# Delivery policy

The source of truth for integer price comparison, delivery disposition and batch admission is src/lib.rt. The AnTT specifications and default proof tactic are separate. No contract is disabled.

Upstream reference: [Rattle](https://github.com/anthropics/rattle/tree/3237c1496bb7566637d2bacf51c67d8c984d4e56). Use an isolated x86-64 Linux build host and a trusted checkout named rattle-upstream beside the ScanPay repository. Follow the upstream compiler bootstrap, then run bazel build //:delivery in this folder. Treat all obligations as open until that build succeeds without any unproved targets. No proof or native compiler success is claimed.

The production bridge ships only a Python export of a restricted subset of the three comparison functions. Run python rattle/trust/export.py --check from the project root. The exporter checks signatures and supported grammar, without compiling contracts. It runs only at build time on trusted source. The deployed server never runs the research toolchain. Integer boundaries and every combination of the four decision flags are exercised against an independent model. Finite tests do not prove equivalence for all inputs.

Run `python rattle/trust/check_model.py` in an offline test environment with
z3-solver 4.16.0.0 to compare the restricted Python decision trees against the
integer predicates. A pass only covers the exported comparisons. It does not
check the Rattle compiler, AnTT specifications, payment engine or external data.
