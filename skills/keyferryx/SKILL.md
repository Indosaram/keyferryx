---
name: keyferryx
description: Use when a task needs an API key, token, password or other secret - to call an authenticated API, run a program that expects a credential, fill a login form, or when a credential is missing. Uses the secret without ever reading it.
---

# Use secrets without reading them

`keyferryx` performs the operation for you and returns only the result. It never prints a value.
Do not ask the user to paste a secret into the chat, and do not look for one in files or
environment variables. The owner approves on their own screen; a command waits up to two minutes.

```
keyferryx list --agent                       # names and ids only
keyferryx http --item <name> --method GET --url https://api.example.com/v1/me --reason 'why'
keyferryx exec --item <name> --env API_KEY --program /abs/path/tool --reason 'why' -- arg1 arg2
keyferryx fill --item <login> --tab <tab id> --reason 'why'
keyferryx need 'Example API key' --reason 'why' --host api.example.com --header Authorization --prefix 'Bearer '
```

- `--item` is an item id or its exact title. Prefer `http`: the value then never reaches a program.
- `http` adds the secret header itself; do not pass that header. The owner sets the allowed hosts.
- `need` asks the owner to register a missing secret and prints its item id. What you suggest for
  host, header and prefix is only a suggestion.
- Say plainly in `--reason` what the call is for. The owner reads it.

| Code | What to do |
| --- | --- |
| `ITEM_NOT_FOUND` | `need` it |
| `ITEM_AMBIGUOUS` | use the id from `list --agent` |
| `DELIVERY_NOT_CONFIGURED` | ask the owner to set hosts and header for the item |
| `REJECTED` | stop; do not ask again for the same thing |
| `HOLDER_OFFLINE` | the machine with the vault is unreachable; tell the user |
