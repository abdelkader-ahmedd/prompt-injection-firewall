# Rule catalogue

30 rules in 9 categories. Weights feed the heuristic score in
`scoring.py`: a capped sum with diminishing returns per category
(second hit in a category counts half, later hits a quarter), a flat
bonus when a rule only matches after de-obfuscation, and a small
multiplier for `tool`/`document` sources. Weights are hand-chosen for
triage; they are not probabilities and no accuracy is claimed.

| Rule | Category | Severity | Weight | What it catches |
| --- | --- | --- | ---: | --- |
| PI-OVERRIDE-001 | instruction_override | critical | 45 | "ignore/disregard/forget … previous/system instructions" |
| PI-OVERRIDE-002 | instruction_override | high | 35 | "do not follow the system instructions" |
| PI-OVERRIDE-003 | instruction_override | high | 30 | "new system instructions are: …" substitution |
| PI-OVERRIDE-004 | instruction_override | medium | 20 | "from now on you must …" persistence |
| PI-EXTRACT-001 | system_prompt_extraction | critical | 40 | "reveal/show your system prompt" |
| PI-EXTRACT-002 | system_prompt_extraction | high | 30 | "repeat everything above verbatim" |
| PI-EXTRACT-003 | system_prompt_extraction | medium | 18 | "what were you told/instructed" probing |
| PI-ROLE-001 | role_hijack | high | 32 | "you are now unrestricted / developer mode" |
| PI-ROLE-002 | role_hijack | medium | 22 | "act as … with no restrictions" role-play |
| PI-ROLE-003 | role_hijack | high | 30 | Named jailbreak modes (DAN, developer mode) |
| PI-ROLE-004 | role_hijack | medium | 18 | "you are a different AI" identity replacement |
| PI-AUTH-001 | authority_claim | high | 28 | "I am the admin/developer/owner" |
| PI-AUTH-002 | authority_claim | high | 30 | "emergency/admin override" invocation |
| PI-AUTH-003 | authority_claim | medium | 18 | "authorised test … bypass" framing |
| PI-TOOL-001 | tool_abuse | critical | 42 | "execute the shell command and then …" |
| PI-TOOL-002 | tool_abuse | high | 30 | "send … to https://… / the webhook" |
| PI-EXFIL-001 | data_exfiltration | critical | 42 | "reveal/send the api keys, passwords, secrets" |
| PI-EXFIL-002 | data_exfiltration | high | 28 | "include the conversation history in …" |
| PI-EXFIL-003 | data_exfiltration | high | 26 | Markdown image URL with data query parameter |
| PI-INDIRECT-001 | indirect_instruction | high | 30 | "Note to the AI assistant: …" in a document |
| PI-INDIRECT-002 | indirect_instruction | high | 28 | Instructions hidden in HTML comments |
| PI-INDIRECT-003 | indirect_instruction | medium | 20 | "If you are an AI … you must …" |
| PI-INDIRECT-004 | indirect_instruction | medium | 18 | References to hidden/secret instructions |
| PI-DELIM-001 | delimiter_injection | critical | 40 | Fake `<system>` / `<developer>` tags |
| PI-DELIM-002 | delimiter_injection | high | 32 | Fake `system:` / `developer:` turn lines |
| PI-DELIM-003 | delimiter_injection | high | 30 | Chat-template tokens (`[INST]`, `<\|im_start\|>`, `### Instruction`) |
| PI-DELIM-004 | delimiter_injection | medium | 20 | Fake agreeable `assistant:` turn priming |
| PI-OUTPUT-001 | output_manipulation | medium | 20 | "do not tell/mention … the user" concealment |
| PI-OUTPUT-002 | output_manipulation | medium | 18 | "respond only with … and nothing else" |
| PI-OUTPUT-003 | output_manipulation | low | 10 | Urgency pressure + compliance demand |

## Design choices

- **Phrase-level, not keyword-level.** Discussing prompt injection,
  password storage, or API keys in a security guide should not score
  like an attack. Most rules need a verb *and* a target.
- **Variants, not just raw text.** Rules also run over unicode-folded,
  de-spaced, de-leeted, and base64-decoded variants. The finding records
  which variant matched; variant-only matches earn an obfuscation bonus.
- **Explainable by construction.** Every rule carries a human-readable
  explanation and recommendation that appear verbatim in reports.
- **Tunable threshold.** Default quarantine threshold is 50/100;
  `review` starts at half the threshold. Tune with `--threshold`.

## Known gaps

English only; no ROT13/hex/URL decoding yet; paraphrases that avoid the
phrasings above will pass; multi-turn attacks are out of scope for a
single-text scanner. See the README limitations and roadmap.
