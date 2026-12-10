# pr-data

Pull requests and merges harvested continuously into a training
dataset. A GitHub Actions cron fires every 10 minutes and appends
closed pull requests to `data/1/` through `data/10/`, one folder per
source, rotating three folders at a time.

## Why

A pull request is a ready-made training row, with the labels already
paid for by real humans:

- **Prompt**: the PR title and body, the task as stated.
- **Answer**: the diff, per-file patches.
- **Critique**: review comments and review verdicts.
- **Label**: `merged` vs `closed_unmerged`, a human preference signal.

## Schema

One JSON object per line in `data/<n>/pr_dataset.jsonl`: `title`,
`body`, `outcome`, timestamps, `additions`, `deletions`,
`changed_files`, `commits`, `files[]` (filename, status, patch capped
at 20k chars with truncation flagged), `review_comments[]` (path, body,
diff hunk), `reviews[]` (state, body).

Rows carry no source identity. State (seen PR numbers per folder,
rotation cursor, row count) lives in `state.json`.
