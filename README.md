# pr-data

Pull requests and merges harvested continuously into a training
dataset. A harvester fires every 5 minutes and appends closed pull
requests to `data/1/` through `data/56/`, one folder per source.
Every folder is hit every run, alternating between the freshest
closed PRs and a backfill siphon that drains each source's full
history oldest first.

## Why

A pull request is a ready-made training row, with the labels already
paid for by real humans:

- **Prompt**: the PR title and body, the task as stated.
- **Answer**: the diff, per-file patches.
- **Critique**: review comments and review verdicts.
- **Label**: `merged` vs `closed_unmerged`, a human preference signal.

## Layout

Rows live in numbered part files, `data/<n>/part-0001.jsonl`,
`part-0002.jsonl`, and so on in harvest order. Parts roll over at
1 MB so every file stays small enough to open and read; a single
row bigger than that gets a part to itself.

## Schema

One JSON object per line: `title`, `body`, `outcome`, timestamps,
`additions`, `deletions`, `changed_files`, `commits`, `files[]`
(filename, status, patch capped at 20k chars with truncation
flagged), `review_comments[]` (path, body, diff hunk), `reviews[]`
(state, body).

Rows carry no source identity. State (seen PR numbers per folder,
backfill page per folder, row count) lives in `state.json`.
