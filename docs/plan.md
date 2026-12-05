# Portfolio position

This file has the shape `projecthub shells generate` gives generated projects, written by hand because `dhcpkit` is **not
yet registered** in `D:\code\PORTFOLIO.md` and this pass does not edit the workspace root. When it is registered,
regenerate this file from the portfolio plan and discard this one. Two documents govern this project and they govern
different things: the obligation table in [../ROADMAP.md](../ROADMAP.md) governs protocol work, and this file governs
sequencing: which wave this project sits in, what has to exist before it can ship behaviour, and what must not be
started while it is unfinished. `PORTFOLIO.md` at the workspace root is the authority on both.

## Position

**Tier: not assigned. Wave: not assigned.** The practical position: a library split out of `pxekit`, whose migration is
gated on pxekit finishing its end-to-end stack. M1 to M4 (the codecs and server cores) can be built before the gate
because they depend on RFCs only; M5 (the migration) cannot.

## Depends on

- **No other project in the workspace.** `dhcpkit` has no dependency on `pxekit` and never will.
- **pxekit's end-to-end stack** for the migration only (`ROADMAP.md` rows `mig.gate`, `mig.freeze`): pxekit's
  `srv.simclient` `[ok]`, and `pxekit-dhcp` no longer being edited. This is the sequencing the brief asked for.
- **The extension-seam design** (`kit.seam.design`), agreed with the pxekit owner, before any code in `pxekit` changes.

## Consumed by

- **pxekit** (`pxekit-dhcp`, then `pxeserve`) after M5. Nothing else yet. A plain lab DHCP server and any future project
  that needs DHCP wire handling are the reason the seam must not name PXE.

## Sequencing rules

- At most two projects in the portfolio carry real effort at once; check `PORTFOLIO.md` before starting M1.
- Do not touch `D:\code\pxekit` before `mig.gate` is `[ok]`. Read it, never edit it, until then.
- Do not start M4 stateful DHCPv6 (`dhcp6.exchange.stateful`) without a consumer (owner decision D4).
- No row is closed on a source marked "not read" in `docs/sources.md`; re-read it first (`src.recheck`, `src.iana`).

Protocol facts come from `docs/rfc-map.md` and the RFC Editor record, never from memory. This file positions the work; it
is not a source for anything a row cites.
