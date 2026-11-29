# Security policy

argus is a security tool, so bugs that let an attacker blind it matter most. For example:

- a way to change a watched file without any finding being reported
- a forged baseline or journal entry that verifies without the key
- a path, file name, or file content that crashes a scan or escapes the HTML report

Please report these privately through
[GitHub security advisories](https://github.com/danielguillaumont/argus/security/advisories/new),
not as a public issue. Include steps to reproduce.

Known, documented limits (see "Threat model" in the README) are not vulnerabilities: an attacker who
holds the sealing key, truncation of the journal's tail, and signature evasion by a careful adversary.
