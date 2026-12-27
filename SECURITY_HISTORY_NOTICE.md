# Sensitive-data history notice

HEAD on this branch removes wallet addresses, bank-routing fields, account identifiers, and street addresses from tracked files, and stops workflows from logging those values.

Deleting or redacting a file on a branch does not remove the values from git history, forks, caches, or public clones. Treat historical values as exposed.

Required follow-up, each needing separate owner approval:

1. Rotate every exposed credential and payment identifier that appeared in history.
2. Rewrite history with `git-filter-repo` only after the owner authorizes the rewrite.
3. Ask GitHub Support to purge cached views if the repository was public while the values were present.

This notice does not itself rotate keys, rewrite history, or change repository visibility.
