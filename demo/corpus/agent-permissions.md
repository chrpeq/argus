# What AI agents may and may not do

Coding agents run with shell access, so the boundary is written down and enforced in the core.

- An agent may record evidence: notes, decisions it observed, command outcomes.
- An agent may propose a risky operation, such as deleting a record or publishing a file. The
  proposal is stored as evidence only and nothing is executed.
- An agent may never confirm a risky write itself. Removing an event or a backup needs a human
  source, and every removal leaves an audit record with the before state.

The MCP server exposes read tools plus `log` and `propose`; it has no destructive tool at all.
