# AIX_Audit — IBM AIX security assessment toolkit

Two complementary `ksh` scripts for assessing the security of an IBM AIX host
during an **authorised** audit or penetration-test engagement. Both run *on*
the AIX server as an ordinary user, are written for ksh88 (the AIX default) and
ksh93, and are built to work through PuTTY and CyberArk PSM/PSMP brokered
sessions (plain-text output, `sudo -n` only, paste-friendly).

> **Authorised use only.** Run these only on systems you own or are explicitly
> engaged to assess.

## The two tools

| Script | Mode | What it does | Detail |
|--------|------|--------------|--------|
| [`aix_audit.ksh`](AUDIT_README.md) | **read-only audit** | Checks the host against the CIS IBM AIX Benchmark and common local misconfigurations. Changes nothing; only reads files and runs listing commands. Items that need root are reported `SKIP` rather than guessed. | [AUDIT_README.md](AUDIT_README.md) |
| [`aix_pentest.ksh`](PENTEST_README.md) | **active local assessment** | Finds local privilege-escalation vectors, lists them as a numbered menu, and on your command runs a **non-destructive proof** of each. Includes a built-in **CVE suggester** and a read-only **recon** phase. | [PENTEST_README.md](PENTEST_README.md) |

## How they relate

They answer two different questions and are meant to be run in order:

1. **`aix_audit.ksh` — "what is misconfigured?"** Start here. It is completely
   read-only and safe to run on any in-scope host, including production, and
   maps findings to CIS Benchmark item numbers. Use it for the baseline and for
   compliance-style reporting.

2. **`aix_pentest.ksh` — "what is actually exploitable?"** Then run this. It
   takes the misconfigurations further: it *proves* which ones a local user
   could turn into root (writable root-run scripts, library/setuid hijack, sudo
   and RBAC escalation, …), flags known CVEs for the installed fileset levels,
   and enumerates the host's network/credential/lateral-movement surface. Its
   proofs are deliberately non-destructive — they demonstrate a primitive
   exists, they do not install payloads, persistence, or backdoors, and they do
   not try to evade detection.

In short: the audit script tells you what's wrong; the pentest script tells you
what an attacker could do with it.

## Quick start

```sh
# Get the scripts onto the AIX host (pscp/WinSCP, or paste through PuTTY if
# CyberArk PSM blocks file transfer — see the per-tool READMEs).

ksh aix_audit.ksh            # read-only CIS/misconfig audit
ksh aix_pentest.ksh          # active privesc assessment (interactive menu)
ksh aix_pentest.ksh -C       # just the AIX CVE suggester
ksh aix_pentest.ksh -R       # just the read-only recon phase
```

Each writes a timestamped output folder under `$HOME` (`report.txt`,
`findings.csv`, a `details/` directory, and a `.tar` of everything). Remove it
when you are done — it maps the host's weak points.

See **[AUDIT_README.md](AUDIT_README.md)** and
**[PENTEST_README.md](PENTEST_README.md)** for full options, the checks each
performs, transfer instructions for PuTTY/CyberArk, and current limitations.

## Shared constraints and status

- ksh88/ksh93 compatible; syntax-checked with `ksh93` and smoke-tested on Linux.
- Plain-text output by default so CyberArk PSM session recordings stay readable
  (`-c` enables colour).
- **Not yet run on a real AIX host** — expect a few checks to need tuning on the
  first real run (noted in each tool's README).
