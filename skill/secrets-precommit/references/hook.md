# Running the scan on every commit with your own hook

This skill does not install anything. If the user wants automatic checks, they can create
`.git/hooks/pre-commit` in their repository, make it executable, and point it at the copied script:

```sh
#!/bin/sh
# .git/hooks/pre-commit
files=$(git diff --cached --name-only --diff-filter=ACM)
[ -z "$files" ] && exit 0
# shellcheck disable=SC2086
exec python3 path/to/skill/scripts/scan_secrets.py $files
```

A non-zero exit blocks the commit. Paths with spaces need a different file-passing approach (for example
`git diff --cached --name-only -z --diff-filter=ACM | xargs -0 python3 path/to/skill/scripts/scan_secrets.py`).
Hooks are local to each clone, so a shared repository should also run the scan in CI.
