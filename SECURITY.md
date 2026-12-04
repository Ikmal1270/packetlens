# Security policy

PacketLens parses untrusted input: capture files that may have been crafted by an attacker. Bugs that let a capture crash the analyser, exhaust memory, or inject content into the HTML report are security issues.

## Reporting a vulnerability

Please do not open a public issue. Email **ikmalrosli2001@gmail.com** with:

- a description of the problem and its impact
- a capture file or script that reproduces it
- the PacketLens version (`packetlens --version`)

You will get a reply within 7 days. Once a fix is released you will be credited, unless you prefer not to be.

## Supported versions

Only the latest release receives security fixes.

## Handling captures safely

- Reports mask every captured password, but they still contain IP addresses, hostnames, usernames and URLs. Treat them as confidential.
- Do not share real captures in issues. Reproduce the problem with a synthetic capture from `tests/pcapgen.py` where possible.
