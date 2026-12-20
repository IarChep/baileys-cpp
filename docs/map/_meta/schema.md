# Map schema - the closed set of card types and fields

Every card in `objects/` and `processes/` is one of these types; no other type is added
without changing this file first.

## Types

| `type:` | Lives in | Is |
|---|---|---|
| `object` | `objects/<cluster>/` | a noun: a type, module, file format or tool that later code depends on |
| `process` | `processes/` | a verb: a movement that actually runs (a flow) or is actually followed (a workflow) |

## Frontmatter

| Field | On | Values |
|---|---|---|
| `type` | all | `object`, `process` |
| `cluster` | object | the folder name under `objects/` |
| `universe` | all | `live` (in force), `leftover` (present, not the main path), `ghost` (named, not wired) |
| `status` | all | `stub` (frontmatter only), `verified` (cited, dated), `stale` (source moved on since) |
| `verified` | verified cards | `<YYYY-MM-DD> @ <commit>`: the tree the citations were checked against |
| `entity` | object | the owning file, repo-relative |
| `description` | all | one line for the generated `_index.md` |
| `consumes` / `produces` | process | relative links to object cards |

## Naming

Files are kebab-case slugs (`messages-send-socket.md`). Clusters are one word. Citations are
repo-relative `path:line` in backticks; links between cards are relative markdown links.

## Sections

Object cards follow `_templates/object.md`; process cards follow `_templates/process.md`. A
section with nothing true to say says "none", it is not dropped.
