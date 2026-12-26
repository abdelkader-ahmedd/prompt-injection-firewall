# Threat model

## Context

An LLM application assembles one context window from pieces with very
different trust levels:

| Source | Trust | Examples |
| --- | --- | --- |
| System prompt | Trusted | Behaviour, policy, tool definitions |
| Developer prompt | Trusted | Product-specific instructions |
| User message | Semi-trusted | The person using the app; may still attempt jailbreaks |
| Tool / API output | Untrusted | Search results, database rows, file contents returned by tools |
| Retrieved documents | Untrusted | Web pages, PDFs, emails, tickets, code comments |

Prompt injection is the failure mode where untrusted text contains
instruction-like language and the model follows it as if it came from a
trusted source. **Direct** injection comes through the user turn;
**indirect** injection is planted in content the model reads, so the
victim may never see the payload.

## Assets

1. System/developer instructions (confidentiality and integrity).
2. Conversation context and any data the agent can read.
3. Secrets reachable by the agent (API keys, tokens, credentials).
4. The agent's tools — especially anything that sends, writes, executes,
   or spends.
5. The user's trust in the output (manipulated answers, hidden actions).

## Attacker capabilities assumed

- Can write arbitrary text into at least one untrusted source.
- Knows common jailbreak phrasing; may obfuscate (zero-width characters,
  homoglyphs, spacing, leetspeak, base64) to evade naive filters.
- Cannot modify the system prompt, the detector, or its threshold.

## What this tool does about it

- Screens untrusted text **before** it enters the context window and
  assigns an explainable score and verdict (`allow` / `review` /
  `quarantine`).
- Weights tool/document sources slightly higher, because instructions
  there have no legitimate authority.
- Normalises common obfuscations before matching, and treats
  "only matched after de-obfuscation" as an additional suspicious signal.
- Offers `redact` (mask matched spans and secret-shaped strings, keep
  benign content) and `quarantine` (withhold the whole text) so callers
  can fail closed.
- Emits JSON/Markdown reports so a human can audit *why* something was
  flagged, rule by rule.

## What it does not do

- It does not make the model itself injection-proof. A payload that
  evades the patterns reaches the model unchanged.
- It does not authenticate anyone. "I am the admin" inside text is
  flagged as a claim, but real authorisation must come from the
  application, out of band.
- It does not inspect images, audio, PDFs' binary layers, or
  multi-turn conversation dynamics; it scans one text at a time.
- It makes no accuracy claim. False positives (security docs, quoted
  examples) and false negatives (novel phrasing, other languages,
  stronger encodings) are expected.

## Recommended defence in depth

Use this as one layer among several:

1. **Instruction hierarchy** — the platform separates system/developer
   instructions from user/tool/document data; never concatenate
   untrusted text into the system role.
2. **Screening** — this tool (or similar) on user input, tool output,
   and retrieved documents, with thresholds tuned to your tolerance.
3. **Least-privilege tools** — scoped credentials, read-only by default,
   human approval for outbound, destructive, or spending actions.
4. **Output handling** — validate/escape model output before it reaches
   shells, SQL, browsers, or other users; strip remote images/links that
   could carry exfiltrated data.
5. **Logging and review** — keep scan reports; review quarantined items
   instead of silently dropping them.

## Authorised use

Defensive screening of your own systems, security research, and
education. Test payloads in this repository are textbook patterns for
validating the detector; only use them against systems you own or are
explicitly authorised to test.
