# Trust boundaries

LISA runs the agent loop and proposes work. Andromeda owns authorization, isolation, credentials, budgets, audit and recovery. Distinguish task proposals from evidence of execution. The trust kernel, harness and tool processes have separate identities. The human control surface provides independent approval.

Ring 0 mechanisms change through releases. Clean sessions can tighten Ring 1 rules. Relaxing rules requires out-of-band approval. Ring 2 capabilities have approval requirements for executable changes and sensitive resources. Carry session taint into change classification and keep the recovery path independent of LISA.

Read the [target architecture](../../../docs/v0.2/02-target-architecture.md) for the design and the [roadmap](../../../docs/v0.2/04-roadmap.md) for milestone gates.
