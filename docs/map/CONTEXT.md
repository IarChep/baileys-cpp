# How to walk the map

The map answers two questions about `src/`, `tests/` and the build: *what is X* and *what else
moves if I change X*. The source tree stays the truth; every card cites it as `path:line`.

## Walk

1. Start at [AGENTS.md](AGENTS.md): pick a cluster, open its `_index.md` (generated, one line
   per card with its status), open one card.
2. Changing something: open [effects/CONTEXT.md](effects/CONTEXT.md) first; it names the cards
   to read. Follow a card's **Hits**, not the whole cluster.
3. Following a flow: [processes/CONTEXT.md](processes/CONTEXT.md) lists them; each step cites
   the code that runs it.
4. Never load a whole cluster or the whole `objects/` folder: the indexes exist so you don't.

## Universes

| Universe | Meaning here |
|---|---|
| live | in force: implement and cite against it |
| leftover | present but not the main path (IXWebSocket, kept for tests and benchmarks only) |
| ghost | named but not wired: do not build on it |

## Trust

A `verified` card was checked against the commit in its `verified:` field. If the code at that
path has changed since, the card is `stale` until re-checked: the code wins, fix the card.

## Maintain

- New noun: copy `_templates/object.md` into its cluster, fill it, then
  `python -I docs/map/_tools/index.py docs/map/objects/<cluster>`.
- After any edit: `python -I docs/map/_tools/links.py docs/map` must pass.
- A change that moves a card's Hits updates the card and [effects/CONTEXT.md](effects/CONTEXT.md)
  in the same commit.
