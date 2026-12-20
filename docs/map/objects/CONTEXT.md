# objects - the nouns

One card per type, module, file format or tool that other code depends on, clustered by the
question an editor asks, not by folder. Each cluster has a generated `_index.md`.

## Inputs

- Reference (every card): `../_templates/object.md`
- Reference (every card): `../_meta/schema.md`
- Working (this card): the source files the card cites, under the repo root

Do NOT load: other clusters' cards, `third_party/`, `tests/fuzz/corpus/`.

## Process

1. Copy `_templates/object.md` into `<cluster>/<slug>.md`.
2. Read the owning file and the code that uses it; cite `path:line` for every claim.
3. Write Hits / Does not hit first-order only; name the wrong next card under Does not hit.
4. Set `status: verified` and `verified: <date> @ <commit>`.
5. Run `python -I docs/map/_tools/index.py docs/map/objects/<cluster>` from the repo root.

## Outputs

- `<cluster>/<slug>.md`, `<cluster>/_index.md`

## Check

`python -I docs/map/_tools/links.py docs/map` passes, and every `path:line` in the card opens
on the line it describes at the `verified` commit.
