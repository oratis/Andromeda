---
name: andromeda-models
description: Which models and providers are configured and how to switch them. Never ask the user to paste an API key into chat.
---

# Models and providers

- **See what is configured:** `andromeda_models_list` lists the providers
  (never their keys) and which model each tier uses. LISA has two tiers:
  strong (chat, plan, execute) and small (triage, summarize).
- **Check a provider:** `andromeda_models_probe` checks that a provider is
  reachable with its stored key, and optionally that a model is listed.

## Switching models

- **Another model of a configured provider:** a change to
  `models/routes.toml` (domain `andromeda`) through the `andromeda-change`
  steps. It does not loosen anything.
- **A new provider:** a change to `models/providers.toml`. It adds an
  outbound host, so a person must confirm it.
- Use the model names the provider lists (`andromeda_models_probe` with a
  `model` tells you whether it is listed), as the provider writes them. Do
  not write the `@<provider>/<model>` form LISA sees for some models (the
  gateway makes it), and do not use a name only to reach a provider through
  LISA's own name prefixes (`grok-`, `kimi-`, `deepseek-`, …): providers are
  chosen in `models/providers.toml` and `models/routes.toml`.

## API keys

Only a person can enter an API key, on the machine, with
`andromeda keys add <provider>`. **Never ask the user to paste a key into
the chat**, never put a key in a file or a change, and never repeat one you
see. If a provider's key is missing or rejected, tell the user that command.
