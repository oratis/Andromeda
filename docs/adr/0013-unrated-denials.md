# ADR 0013. Preserve explicitly unrated authorization denials

- **Status:** Accepted
- **Date:** 2026-12-04
- **Deciders:** Repository owner

## Context

Schema v2 defines four risk levels. Ring 0 changes are immutable and have no level. Some malformed call shapes also terminate authorization before a level can be computed.

## Decision

The decision always carries a JSON `risk` key. Denials before rating use `null`. Any call containing a Ring 0 change is denied with `risk: null`, including a batch that also contains normally rated actions. Allow, Ask and rated denials carry their computed risk. Preserve the value through storage, replay and audit presentation.

## Consequences

A consumer can distinguish an unrated denial from an L0 reasoning action. A missing key is a malformed decision. Persistent fixtures cover rated and unrated cases.

## Exit / replacement condition

Any change to the risk representation must specify how already-persisted decisions are decoded.
