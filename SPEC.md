# Specification

## Goal

A self-contained alert queue that a junior SOC analyst can run on one machine and explain
line by line.

## Existing work (short search, December 2026)

This was a short web search, not a survey. Only what the linked pages or search results
said is repeated here; none of these tools were installed or tested.

| Tool | Notes |
|---|---|
| [TheHive](https://docs.strangebee.com/thehive/installation/licenses/about-licenses/) | Well known case management. Version 5 is commercially licensed with a free community licence; version 4 was AGPL. |
| [DFIR-IRIS](https://github.com/dfir-iris/iris-web) | Collaborative incident response platform, LGPL-3.0. Runs as several Docker services with PostgreSQL. |
| [Alerta](https://github.com/alerta/alerta) | Monitoring alert system, Apache 2.0. Needs PostgreSQL or MongoDB. |
| [Keep](https://github.com/keephq/keep) | Alert management with deduplication and correlation; a larger platform. |
| [SOCops](https://github.com/diagonalciso/Socops) | Small Python and SQLite SOC queue built around Wazuh. |

Conclusion: the idea is not new, and mature tools do far more. What this project adds is
being small: one process, one SQLite file, readable rules. It is a learning project.

## Requirements

1. Ingest alerts by JSON API and file import (JSON, JSON Lines, CSV).
2. Ignore identical re-deliveries (every field) or repeated event IDs; merge repeats of an open alert within 24 hours.
3. Assign severity by documented rules and show the reasons.
4. Assign, comment, close with a decision and reason, reopen.
5. Append-only audit trail for every change to an alert.
6. Time-to-acknowledge and time-to-close metrics.
7. Server-rendered pages, no JavaScript.
8. Bind 127.0.0.1; require login; CSRF and Host protection; non-local bind only with TLS.
9. Escape all alert text; parameterised SQL; documented backup.
10. Synthetic demo data, labelled; one command demo.

## Out of scope

Multi-server use, roles, single sign-on, enrichment, notifications, automated response.

## Data model

`alerts` (current state), `events` (every accepted raw event), `comments`, `audit`,
`users`, `sessions`, `api_tokens`. See `soc_tickets/db.py`.
