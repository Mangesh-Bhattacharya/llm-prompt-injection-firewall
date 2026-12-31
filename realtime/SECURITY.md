# Security

This is a defensive filter, not a guarantee. Report bypasses by opening an
issue with a synthetic example (never real secrets, system prompts, or user
data). Do not commit real `FW_SYSTEM_PROMPT` / `FW_CANARY_TOKEN` values;
load them from a secret store. Logs and dashboard history intentionally
store hashes/metadata only.
