Read `AGENTS.md`, `PLAN.md`, and `TEST_PLAN.md` completely before writing any code.

Build **Interlock** from scratch following `PLAN.md` strictly, one vertical slice at a time (`F1` through `F8`), in order:
1. Implement all files for the current slice with zero stubs, placeholders, or external API/network calls.
2. Implement the slice's `pytest` suite from `TEST_PLAN.md` (following `pytest 9.2.x` keyword-only `parametrize` rules and Windows PowerShell 5.1 compatibility).
3. Run that slice's `pytest` command and the cumulative `pytest -q` suite. Do not advance to the next slice until all existing tests pass cleanly.
4. After completing `F8`, run:
   - `pytest -v`
   - `python -m interlock --help`
   - A quick search confirming zero `TODO`, `FIXME`, or `NotImplementedError` occurrences in `src/interlock/`.

Report concise progress after each slice (files created, test counts passed, any edge cases resolved) and finish with a brief verification summary and Windows PowerShell 5.1 launch commands.
