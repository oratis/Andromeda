# Incidents and guardrails

- A registry garbage-collected an old base digest and builds stopped. Verify digest availability and the update path for pinned inputs. Distinguish a missing digest from an unavailable registry.
- Nested E2E deadlines exceeded the enclosing job budget. Include retries, diagnostic collection and termination grace periods in the outer budget.
- Carriage returns in serial output hid successful guest markers. Preserve raw output, normalize framing, and match complete marker lines. Distinguish replay of a retained log from a fresh boot.
- Supply tokens through private files or protected channels. Keep values out of command arguments, logs and evidence artifacts.
- Change Ring 0 through verified releases. Review updates to the shared subject, endpoint and audit registries alongside their implementations.
