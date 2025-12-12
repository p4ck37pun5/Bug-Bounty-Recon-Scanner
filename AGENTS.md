# AI Agent Instructions

This project is a Bug Bounty Recon Scanner. When extending or modifying it:

- Do NOT launch intrusive exploits. Only passive recon and light probes.
- Focus on:
  - Discovering admin panels and login endpoints.
  - Detecting missing or weak security headers.
  - Finding obviously sensitive files (.env, config, backups).
- Keep concurrency and rate limits conservative to avoid DoS-like effects.
- Never target domains without explicit permission.
