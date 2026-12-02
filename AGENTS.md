# Design history

This repo keeps its reasons alongside its code. Anyone, human or agent, should
be able to learn from the repo alone why a feature works the way it does.

## Feature docs

Each feature has one doc in its component's `docs/` folder, the single source
of truth for its behaviour (for example, `disnet/docs/routing.md`). Each
component's `docs/README.md` indexes its feature docs. Start with the
[component doc index](README.md#documentation) to find the affected component.

Each feature doc explains:

- **What it does**, in the owner's terms.
- **How the parts connect**, naming the code it lives in (functions, tables,
  endpoints, screens), so a reader can jump from doc to code.
- **Why**: the choices made, the alternatives turned down, and the owner's
  decisions with their reasons ("the owner asked for X because Y"). Code can't
  recover these; the doc is the only place they survive.

Write the current state. When behaviour changes, rewrite the paragraph that
describes it; the history lives in commits. Identify proposals and unfinished
behaviour explicitly. Attribute decisions to the owner only when supported by
recorded evidence; mark missing rationale as unknown.

Before changing a feature, read its doc. Where doc and code disagree, find out
which is right and fix the other in the same change. Add a feature doc and its
index entry when introducing a feature. Keep READMEs as entry points and usage
examples, linking to the authoritative feature docs for behaviour and rationale.

## Commits

The commit message is the design history. Write it as prose:

- what changed, as behaviour the owner would notice;
- why: the problem, the decision, the trade-off;
- the evidence: tests run, benchmark or measurement results, and anything
  known still broken or untested;
- the version, when it changes.

Commit each doc with the code it describes.

## Done

A change is done when the code, its tests, its feature doc and its commit
message all tell the same story.
