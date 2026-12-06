---
name: andromeda-rollback
description: "How to undo changes: find the generation, show the diff, request a rollback."
---

# Undoing changes

Each applied change makes a new generation, an immutable snapshot of the
machine's capabilities. Undoing means returning to an earlier generation's
content, which itself makes a new generation (numbers never go back).

1. **Find the target.** Call `andromeda_generation_list`. It shows each
   generation's source, title and review flag, and which is current and
   which is the last known good.
2. **Show the difference.** Call `andromeda_generation_diff` from the
   current generation to the target and explain to the user what would
   change.
3. **Request it.** Call `andromeda_rollback_request` with `to` (the target)
   and `base_generation` (the current one). This is an ordinary change: it
   goes through the same classification and policy. Rolling back to looser
   rules needs a person's confirmation.
4. **Preview and apply.** Continue with `andromeda_change_preview` and
   `andromeda_change_apply`, as in `andromeda-change`.

If LISA itself is broken and cannot do this, tell the user what to run on
the machine: `andromeda gen rollback --last-good` (or a generation number),
or `sudo andromeda rescue` when Andromeda does not start.
