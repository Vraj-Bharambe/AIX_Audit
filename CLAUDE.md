# AIX_Audit

Repo: https://github.com/Vraj-Bharambe/AIX_Audit (public). Tools: `aix_audit.ksh` (CIS audit), `aix_pentest.ksh` (privesc / CVE suggester).

## Git workflow (standing permission from the owner, 2026-12-17)

- Commit and push changes straight to `main`. No pull request, no asking first.
- Pull (`git pull --ff-only`) before starting work.
- Run `bash -n` on any changed `.ksh` file before committing; do not push a script that fails it.

## Line endings

Scripts run on AIX ksh and must stay LF. This repo has `core.autocrlf=false` set locally; keep it, and check with `file *.ksh` (no "CRLF") before committing.
