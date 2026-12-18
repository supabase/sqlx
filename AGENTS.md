# Maintaining the Supabase SQLx fork

## Before opening or updating a pull request

1. Confirm the PR base and the revisions consumers pin. The maintained branch is
   `supabase/0.9`. Check [upstream SQLx](https://github.com/transact-rs/sqlx)
   for the latest stable release and changes since that release on `main`.
   Flag available upgrades and any compatibility work they require.
2. Identify the upstream release tag included in the base. Review
   `git diff <tag> <base>` by purpose to account for every existing patch,
   including tests and CI. Compare each patch with current upstream behavior
   and the callers that still need it. Reuse earlier findings where neither
   side has changed.
3. For each patch, decide whether to keep it, narrow it, or drop it. Check the
   relevant regression against the upstream replacement before removing a patch.
   If a fix exists only on upstream `main`, record it for the next upgrade.
4. Keep fork-specific logic together and minimize changes to upstream files.
   Compare `git merge-tree --write-tree --name-only <base> <upstream-tip>`
   with the same command using the PR head. Inspect new conflicts and check for
   behavior changes even when the merge is clean.

Summarize the release check, patch decisions and new conflicts briefly in chat.
Explain in the PR why any new divergence is necessary and what would let us
remove it. Keep unrelated upgrades and patch removals separate from feature work.
