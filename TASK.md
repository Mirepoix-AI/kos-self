# Task: test the judge path for a pass that is never settled

`kos/kos.py` is the judge of a small system that runs funded bets. When a bet's frozen check passes but the bet cannot be
settled (for example the worker proposed no learned skill), the objective is not won. It must not stay free forever
either: that pass uses up one of the objective's attempts (`budget.max_attempts`), and when the attempts are used up the
objective is killed with a reason that names "the attempt budget".

The function that does this is `record_objective(objective_id)`. No test drives it. Write one.

## What to do

Add ONE file, `tests/test_kos_judge_unsettled.py`, with at least two tests. Use `unittest`, the standard library, and
`unittest.mock`. Do not change any other file, except the skill proposal described below.

Your tests must show, by calling `kos.record_objective`:

1. With `max_attempts` 2, a first pass that is not settled leaves the objective open and counts as one unsettled attempt
   (`status["unsettled"] == 1`), and a second one kills it, with a `kill_reason` that mentions the attempt budget.
2. With a bigger budget the same two passes leave the objective open.

`record_objective` reads and writes files under `kos.JUDGE`, `kos.BOARD` and `kos.OBSERVED`, and calls helpers that talk
to a board (`bd`, `comment`). Point the first three at a temporary directory, and replace helpers that reach outside the
process with mocks. Do NOT mock `record_objective`, `failures` or `kill`: the point is that the real ones run.

`tests/test_kos_core.py` shows the house style for fixtures.

## How you are checked

A frozen check runs the repository's tests, then runs your test file against the real code and against copies of
`kos/kos.py` with the behaviour broken in ways a good test must notice. Your tests must pass on the real code and fail
on each broken copy. A test that cannot fail does not pass.

## Rules

- Commit your work in the repository you are given. Do not push anywhere else.
- Also commit a learned-skill proposal under `kos-skill/NAME/` with `SKILL.md`, `examples/good.md` and `examples/bad.md`
  (each at least three non-empty lines, good different from bad). It is what you learned doing this task. It is
  required for the bet to settle.
