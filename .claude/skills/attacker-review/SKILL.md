---
name: attacker-review
description: Use when reviewing UltraTon (a Node HTTP/1.1 + HTTP/2 client library) for security - a release, a refactor round's closing review, or any change touching URL parsing, DNS, redirects, proxies, TLS, body reading, HTTP/2, WebSocket or event streams. Also when briefing a subagent to do such a review.
---

# Attacker review (UltraTon)

A defensive review from the attacker's side: look for the attack that works against the app using UltraTon, so it is fixed first. Rules a reviewer was told about are the ones already defended; the loss comes from a path nobody listed.

## Method

1. Do NOT read THREAT_MODEL.md, SECURITY.md or tests that name defenses yet; read `threat-model.md` (here) for attackers/assets only. Read them at the last step to mark findings new or known.
2. Entry-point driven: start at each public entry (`UltraTonClient` methods, `stream`, `events`, `websocket`, agents in `src/agents.ts`, the options object) on HTTP/1 and on HTTP/2, and go down layer by layer to the socket. A finding in one version: search the other.
3. For each attacker x asset pair write the attack as a story, hop by hop; read the code of every hop.
4. Follow the value, not the name: every spelling of a host/IP/URL/header/path, transformed, echoed, cut, cached, pooled, reused on a keep-alive socket or HTTP/2 session by another request.
5. Every channel out: network origin, DNS, redirects, headers, errors/messages, logs, timing, length, which branch ran, resource exhaustion (memory, sockets, timers, event loop, regex).
6. Platform behavior the code does not say: Node's http/http2/tls/net/dns defaults, URL/WHATWG parsing quirks, lookup ordering, happy-eyeballs, socket reuse, abort/timeout races.
7. Variants and chains: grep siblings of each finding, chain with every low.
8. Prove: CONFIRMED only with a failing test or repro against a local loopback server (never real hosts, never heavy payloads on the host PC); else PLAUSIBLE with what would confirm it.

## Report

```
### <n>. <one-line attack> (Critical|High|Medium|Low) — CONFIRMED|PLAUSIBLE — new|known
Attacker: <who, what they control>   Asset: <what is lost>   Entry: <public API + HTTP version>
Path: <file:line hop> -> <hop> -> <sink>
Repro: <test or command>
Fix: <smallest change, and which variants it closes>
```
End with **Not covered:** (must be defensible).

## Briefing a subagent
Give this skill, the code, the entries and the attacker rows it owns. Never invariants, the audit or your suspicion. Opus attackers may consult Fable (Agent tool, model "fable") when stuck on a hard judgment; each consult carries the exact question and code evidence; at most 3 per attacker.
