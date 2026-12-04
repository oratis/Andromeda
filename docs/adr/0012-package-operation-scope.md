# ADR 0012. Bind package grant signatures to permitted operations

- **Status:** Accepted
- **Date:** 2026-12-04
- **Deciders:** Repository owner

## Context

The policy may allow installation and upgrades while reserving removal for separate approval. The original grant proposal identified a manager and package names. Those fields alone cannot express an operation restriction.

## Decision

A v2 package grant includes a required, nonempty set of permitted operations. The wire values are `install`, `remove` and `upgrade`. Serialize the set in a deterministic order for signing. Match the manager, every requested package and the requested operation against the same grant.

## Consequences

A signature covers the operation set. Expanding that set requires a newly signed grant. An old or malformed v2 package resource missing the field fails decoding. V1 retains its existing signing domain and representation.

## Exit / replacement condition

Changing the meaning or wire representation of an issued grant requires a versioned migration.
