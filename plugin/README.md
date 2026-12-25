# Lyntway for Claude Code

Teaches your agent to use the `lyntway` CLI, which can keep a provider
key out of what the agent sends and sign a receipt of what passed. The
plugin itself installs no hook and governs nothing until you run that CLI.

```
/plugin marketplace add lynt-x-global/lyntway-tools
/plugin install lyntway@lyntway
```

The plugin adds a skill the agent reads when a secret is in play, and a
`/lyntway-scan` command. Both drive the `lyntway` CLI, which is installed
on demand by `npx` — nothing here needs an account. The scan and the hook
send nothing anywhere; `guard` passes your agent's traffic on to its
provider, and reports classes and counts — never content — only when the
machine is signed in.

See https://lyntway.com/skill.md for the full reference.
