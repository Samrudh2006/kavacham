# What a guard here is allowed to claim

Three rules, each of them learned by getting it wrong first.

## A fault is only a fault where the guard actually looks

`scripts/check_guards_fail.py` plants one fault per guard and asks the guard to notice. A case
that plants a fault in a place the guard does not read proves nothing: on 2026-12-31 a figure
edited in `FACTS.md` left `check_facts_commands` green, correctly, because that guard compares
what the tool *prints* against `results/measurement.json` and never reads the prose. The case had
to move the record instead. The same mistake has a numeric form: mutating a README row to a value
its own source already carries passes whether or not the guard works.

## A sentinel has to be absent from what the guard compares against

Not from the tree. A whole-tree search refuses a value that appears anywhere - a CSS length, a
byte count, a test total - while the comparison the guard makes never sees it. The check belongs
through the guard's own resolver, and its answer belongs in the output: `sentinel 8888 carried by
this row's source (36)? no`.

## A floor that can be lowered is not a floor

Every ratchet here is the number its own file computes: the number of cases the harness declares,
the number of guards the runner enumerates. A number typed into a config can be typed smaller in
the same commit that removes the thing it protects, and the two cancel. Where the number must be
written down, it may only raise the bar.

## The register

`python3 scripts/check_guards_fail.py` prints every run: cases proved, guards with a case,
guards excepted with a reason, and guards with neither. A guard with neither is named rather than
counted, and an exception carries the reason it cannot be moved by a planted fault. `check_svg_claims`
is excepted here because this repository has no SVG: it reports ADVISORY over an honest zero
rather than a pass, and it runs in the sweep rather than in ci.
