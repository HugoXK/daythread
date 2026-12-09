## Appendix I — Seat allocation and object binding

A seat is an **allocation**, not a label. The dispatching Lead allocates; a
reviewer's line is a claim and never allocates by itself.

1. **Format.** An allocation is a PR comment whose first line is exactly:

   ```
   Seat-claim: <full 40-hex sha> seat=<n>/<m> reviewer=<Daythread Reviewer 1|2> by=<login> at=<UTC>
   ```

   A short SHA, a wrapped line, or a `Seat-claim:` inside the body but not on
   line 1 is a quotation and is refused by name.

2. **One governing line per head.** The earliest Lead line at a head governs.
   A later Lead line governs only if it carries `Supersedes: <comment-id>`
   naming the current line; otherwise the earlier governs and the later is a
   surplus dispatch, reported with both comment ids.

3. **Claims.** A reviewer line is valid only when the Lead names that reviewer
   at the head, or, with no Lead line, when it is the earliest seat line at the
   head. The fallback is provisional for the reviewer's first object or 15
   minutes, whichever comes first; it is void after that and never binds an
   object posted before it.

4. **Object binding.** A formal object counts only when its `Reviewer:` line
   names the reviewer in the governing allocation. Every other non-dismissed
   object is surplus and must be dismissed with
   `Superseded by review <id> on <sha>` or reported as surplus. An attestation
   sentence cannot bind a seat the object does not name.

5. **History is reported, not rewritten.** The audit does not reopen, re-label
   or undo a past merge, including the `#395` attestation. The first 72 hours
   after this lands are WARN only; the same head FAILs after the cutoff.

### Worked examples

- **`#394` head 3 and head 5.** The allocation named Reviewer 1; the only
  object said `Reviewer: Daythread Review Lead`. Object binding makes the
  object surplus until a canonically dismissed object names the allocated
  seat. That object (`6212800245`, `Reviewer: Daythread Reviewer 1`) is the
  shape the rule makes mandatory.
- **`#395`.** The allocation named Reviewer 1; the object said Review Lead and
  carried its own `Seat: 1 of 1`. The merge rested on a prose attestation.
  Under this rule the attestation cannot bind; the object is surplus.
- **`#396`.** A reviewer line named Reviewer 2 at `T`; the Lead named Reviewer 1
  at `T+18s`. The Lead's line is the allocation and the reviewer line is void
  with its comment id; the 18-second lead is a claim, not an allocation.

The reviewer's line is a claim. The Lead's line is the allocation.
