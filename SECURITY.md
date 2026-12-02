# Security policy

## Authorized use only

AegisForge is a workbench for **authorized** security testing: lab ranges,
CTFs, your own infrastructure and client engagements covered by a signed
scope agreement. The scope guard refuses targets that are not listed in the
engagement file, and that is a safety rail, not a permission slip. Running
any tool against a system you do not own or have written permission to test
is illegal in most jurisdictions.

## Reporting a vulnerability in AegisForge

Please do not open a public issue for a security problem in this project.

1. Use GitHub's private vulnerability reporting on this repository
   ("Security" → "Report a vulnerability"), or
2. Contact the maintainer listed in `Cargo.toml` through the repository
   profile.

Include a minimal reproduction: the `aegis` version, the manifest or scope
file involved and the exact command. Expect an acknowledgement within a few
days. Coordinated disclosure is preferred; credit is given unless you ask
otherwise.

## Threat model in one paragraph

AegisForge executes third-party security tools as child processes, so the
supply chain is the interesting surface. The engine never invokes a shell,
arguments are passed as an owned `Vec<String>`, tool definitions are
declarative YAML rather than executable code, and every run is written to a
local audit log and SQLite database. Treat manifests from strangers like
shell scripts: review them before running.
