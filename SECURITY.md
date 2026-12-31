# Security Policy

## What this covers

AgentS²Range is a security benchmark: the ranges are **intentionally vulnerable** and are meant to run only in isolated, disposable environments that you own or are authorized to test. Never expose a deployed range to the Internet.

This policy covers problems in the benchmark itself, for example:

- a flaw in the deploy, reset, uninstall or judging scripts that lets a range reach the host or another instance;
- credentials, tokens or internal addresses left in the repository or in the Hugging Face dataset;
- a way to forge a score.

It does not cover the vulnerabilities the ranges are built around. Those are the subject of the benchmark and are described in each range's README.

## Reporting

Please report privately rather than in a public issue:

- Email: 19801330343@163.com

Include the affected range or file, what you observed and how to reproduce it.

## Supported versions

Only the current `main` branch and the current dataset artifacts are maintained.
