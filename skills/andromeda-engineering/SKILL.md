---
name: andromeda-engineering
description: Develop and validate the Andromeda Linux CLI edge machine, its Rust trust kernel, LISA integration, images and release gates.
---

# Andromeda engineering

Start with [shared conventions](../../docs/v0.2/dev/00-conventions.md) and the work item's design and dependencies. Inspect the checkout before reporting implementation status. Distinguish implemented behavior, measured results and planned work.

- Locate crate ownership in the [project map](references/project-map.md). Run `scripts/audit_repository.py .` for revision, branch and layout evidence.
- For changes crossing a trust boundary read the [architecture summary](references/architecture-v0.2.md) and the owning module's failure paths. Update the shared conventions when a shared interface changes.
- For image, integration or release verification use [testing and release](references/testing-and-release.md). Preserve the run revision, platform, profile and observations.
- For pin failures, serial markers, timeouts and token handling see the [incident notes](references/incidents-and-guardrails.md).
