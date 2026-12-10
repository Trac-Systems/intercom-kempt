# Kempt

Kempt keeps your computer tidy and safe. It runs on Windows, macOS and Linux and works best as an
[AgentHub](https://github.com/Trac-Systems/agent-hub) app.

- **Space**: finds old build output, caches, rotated logs and old agent sessions, and sets them aside safely. Everything
  goes to a quarantine first, so you can put it back.
- **Vitals**: free disk space per drive with a time-to-full estimate, and memory pressure.
- **Packages**: checks lockfiles and installed packages (npm, PyPI, crates.io, Go, Maven, NuGet, RubyGems, Packagist)
  against offline OSV advisory lists, including known malicious packages.
- **Agents**: MCP servers that load unpinned code, keys in agent settings, hooks that download code, agents that may run
  anything without asking.
- **Extensions and startup**: fake wallet extensions, sideloaded extensions with wide access, startup items that
  download code or run from temporary folders.
- **Keys and wallets**: credential files other users can read, SSH keys without a passphrase, unencrypted wallet key
  files, and (opt-in) keys and recovery phrases left in files, shell history or agent chats. Values are never stored:
  only the kind, the place and a short fingerprint.

Kempt has no npm dependencies. It reads only; it changes something only when you act in the dashboard. Nothing it finds
leaves your computer.

```
kempt start            # run the app (AgentHub does this for you)
kempt open             # open the dashboard in your browser
kempt scan [check]     # one-off check, prints JSON
kempt mcp              # MCP server for agents
```

Tests: `node --test --test-concurrency=1 test/*.test.js`

License: MIT
