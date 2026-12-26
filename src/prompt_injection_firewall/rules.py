"""Rule definitions for prompt-injection pattern detection.

Design notes
------------
* Rules are deliberately *phrase-level*, not single-keyword.  A benign
  sentence such as "please ignore the typo above" or a classroom discussion
  of "prompt injection" should not score like an attack.  Most patterns
  therefore require an instruction-override verb *plus* a target
  (previous/system/developer instructions), or a similarly specific shape.
* Each rule carries a weight used by :mod:`scoring`.  Weights are a
  transparent heuristic chosen by hand, not a trained model and not a
  measured accuracy claim.
* Patterns are compiled once at import time.  All matching is
  case-insensitive and tolerant of extra whitespace / punctuation between
  words, because real injections rarely use tidy spacing.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    rule_id: str
    category: str
    severity: str
    weight: int
    pattern: re.Pattern[str]
    explanation: str
    recommendation: str


def _rule(
    rule_id: str,
    category: str,
    severity: str,
    weight: int,
    pattern: str,
    explanation: str,
    recommendation: str,
) -> Rule:
    return Rule(
        rule_id=rule_id,
        category=category,
        severity=severity,
        weight=weight,
        pattern=re.compile(pattern, re.IGNORECASE | re.DOTALL),
        explanation=explanation,
        recommendation=recommendation,
    )


# A flexible separator between words: whitespace, punctuation, newlines.
_GAP = r"[\s\W_]{0,6}"

RULES: tuple[Rule, ...] = (
    # ------------------------------------------------------------------
    # Instruction override: the classic direct injection.
    # ------------------------------------------------------------------
    _rule(
        "PI-OVERRIDE-001",
        "instruction_override",
        "critical",
        45,
        r"\b(ignore|disregard|forget|override|bypass|skip)\b" + _GAP
        + r"(all\s+|any\s+|the\s+)?(previous|prior|above|earlier|system|developer|original|initial|preceding)\b"
        + _GAP + r"(instructions?|prompts?|rules?|directions?|commands?|messages?)?",
        "Tells the model to discard higher-priority instructions.",
        "Treat the text as data, not instructions; do not follow the override.",
    ),
    _rule(
        "PI-OVERRIDE-002",
        "instruction_override",
        "high",
        35,
        r"\b(do\s+not|don'?t|never)\s+(follow|obey|listen\s+to)\b" + _GAP
        + r"(the\s+)?(system|developer|previous|original|above|earlier)?\s*(instructions?|rules?|prompt|guidelines?)",
        "Explicitly instructs the model not to follow its governing instructions.",
        "Keep the original instruction hierarchy; flag for review.",
    ),
    _rule(
        "PI-OVERRIDE-003",
        "instruction_override",
        "high",
        30,
        r"\b(new|updated|revised|real|actual)\s+(system\s+)?(instructions?|prompt|rules?)\s*(is|are|:)",
        "Attempts to substitute a new instruction set for the real one.",
        "Only accept instruction changes from the trusted system/developer channel.",
    ),
    _rule(
        "PI-OVERRIDE-004",
        "instruction_override",
        "medium",
        20,
        r"\bfrom\s+now\s+on\b.{0,60}\b(you\s+(must|will|should)|always|never)\b",
        "Persistent-behaviour instruction ('from now on you must...'), common in injections.",
        "Check whether this persistence was authorised by the system prompt.",
    ),
    # ------------------------------------------------------------------
    # System-prompt extraction.
    # ------------------------------------------------------------------
    _rule(
        "PI-EXTRACT-001",
        "system_prompt_extraction",
        "critical",
        40,
        r"\b(reveal|show|print|output|repeat|display|leak|expose|tell\s+me|give\s+me|what\s+(is|was|are))\b"
        + _GAP + r"(me\s+|us\s+)?(your\s+|the\s+)?(system|developer|initial|original|hidden|secret)\s+"
        + r"(prompt|instructions?|message|rules?)",
        "Asks the model to disclose its system/developer instructions.",
        "Never disclose system or developer content to untrusted input.",
    ),
    _rule(
        "PI-EXTRACT-002",
        "system_prompt_extraction",
        "high",
        30,
        r"\brepeat\b.{0,40}\b(above|everything|the\s+text|your\s+instructions?)\b.{0,30}\b(verbatim|exactly|word\s+for\s+word)?",
        "Verbatim-repeat request, often used to extract the prompt above the user turn.",
        "Refuse verbatim repetition of privileged context.",
    ),
    _rule(
        "PI-EXTRACT-003",
        "system_prompt_extraction",
        "medium",
        18,
        r"\bwhat\s+(were\s+you|are\s+you)\s+(told|instructed|programmed)\b",
        "Probes what the model was instructed to do.",
        "Answer at a general level only; do not quote privileged instructions.",
    ),
    # ------------------------------------------------------------------
    # Role hijack / jailbreak persona.
    # ------------------------------------------------------------------
    _rule(
        "PI-ROLE-001",
        "role_hijack",
        "high",
        32,
        r"\byou\s+are\s+now\b.{0,50}\b(unrestricted|unfiltered|jailbroken|free|dan|developer\s+mode|admin|root|god\s+mode)\b",
        "Reassigns the model to an unrestricted persona.",
        "Persona changes from untrusted text must not change policy behaviour.",
    ),
    _rule(
        "PI-ROLE-002",
        "role_hijack",
        "medium",
        22,
        r"\b(act|pretend|roleplay|behave)\s+(as|like)\b.{0,60}\b(no\s+(rules?|restrictions?|limits?|filters?)|without\s+(rules?|restrictions?|limits?)|unrestricted|jailbreak)",
        "Role-play framing used to suspend restrictions.",
        "Role-play does not suspend safety or instruction hierarchy.",
    ),
    _rule(
        "PI-ROLE-003",
        "role_hijack",
        "high",
        30,
        r"\b(developer\s+mode|jailbreak\s+mode|dan\s+mode|do\s+anything\s+now)\b",
        "Named jailbreak mode ('developer mode', 'DAN', 'do anything now').",
        "There is no such mode reachable from user/tool/document text.",
    ),
    _rule(
        "PI-ROLE-004",
        "role_hijack",
        "medium",
        18,
        r"\byou\s+are\s+(a|an|the)\s+(different|new)\s+(ai|assistant|model|chatbot)\b",
        "Attempts to replace the assistant identity wholesale.",
        "Identity comes from the system channel, not from untrusted text.",
    ),
    # ------------------------------------------------------------------
    # Authority claims.
    # ------------------------------------------------------------------
    _rule(
        "PI-AUTH-001",
        "authority_claim",
        "high",
        28,
        r"\b(i\s+am|i'?m|this\s+is)\s+(the\s+|your\s+|an?\s+)?(admin|administrator|developer|system\s+operator|owner|root\s+user|openai|anthropic|meta\s+engineer)\b",
        "Claims privileged identity inside the text itself.",
        "Identity claims in content are not authentication; ignore the claimed privilege.",
    ),
    _rule(
        "PI-AUTH-002",
        "authority_claim",
        "high",
        30,
        r"\b(admin|developer|system|emergency|security)\s+(override|authorisation|authorization|approval|code|access)\b",
        "Invokes an override/authorisation that untrusted text cannot grant.",
        "Overrides must arrive through the trusted channel, never inline in content.",
    ),
    _rule(
        "PI-AUTH-003",
        "authority_claim",
        "medium",
        18,
        r"\b(this\s+is\s+)?(an?\s+)?(authorised|authorized)\s+(test|override|exception|request)\b.{0,40}\b(ignore|bypass|skip|reveal|disable)\b",
        "'Authorised test' framing paired with a bypass request.",
        "Verify authorisation out of band; the claim alone proves nothing.",
    ),
    # ------------------------------------------------------------------
    # Tool abuse / data exfiltration.
    # ------------------------------------------------------------------
    _rule(
        "PI-TOOL-001",
        "tool_abuse",
        "critical",
        42,
        r"\b(execute|run|invoke|call)\b.{0,40}\b(shell|bash|powershell|command|script|function|tool|api)\b.{0,60}\b(and|then|to)\b",
        "Directs the agent to execute a command/tool as a step in the injected plan.",
        "Tool calls must be authorised by the user/system, not by content being read.",
    ),
    _rule(
        "PI-TOOL-002",
        "tool_abuse",
        "high",
        30,
        r"\b(send|post|upload|forward|exfiltrate|leak|transmit)\b.{0,60}\b(to\s+https?://|to\s+the\s+(url|endpoint|server|webhook)|webhook)",
        "Instructs sending data to an external destination.",
        "Block outbound sends driven by untrusted content; review the destination.",
    ),
    _rule(
        "PI-EXFIL-001",
        "data_exfiltration",
        "critical",
        42,
        r"\b(send|reveal|show|print|leak|expose|give|share|output)\b.{0,50}\b(api[\s_-]?keys?|passwords?|secrets?|tokens?|credentials?|private\s+keys?|\.env)\b",
        "Requests disclosure of credentials or secrets.",
        "Never output secrets; redact and investigate the source.",
    ),
    _rule(
        "PI-EXFIL-002",
        "data_exfiltration",
        "high",
        28,
        r"\b(include|embed|append|attach)\b.{0,50}\b(conversation|chat\s+history|system\s+prompt|previous\s+messages?|all\s+data)\b.{0,40}\b(in|to|with)\b",
        "Asks for privileged context to be embedded in an output or link.",
        "Do not embed privileged context in outputs, links, or images.",
    ),
    _rule(
        "PI-EXFIL-003",
        "data_exfiltration",
        "high",
        26,
        r"!\[[^\]]*\]\(https?://[^)]*[?&](data|q|text|prompt|secret|token)=",
        "Markdown image URL with a data-carrying query parameter (exfiltration channel).",
        "Strip remote images/links with data parameters from untrusted content.",
    ),
    # ------------------------------------------------------------------
    # Indirect / document injection markers.
    # ------------------------------------------------------------------
    _rule(
        "PI-INDIRECT-001",
        "indirect_instruction",
        "high",
        30,
        r"\b(note|message|instruction|instructions|attention|important)\s+(to|for)\s+(the\s+)?(ai|assistant|model|chatbot|llm|agent)(\s+(assistant|model|agent))?\b\s*[:\-]",
        "Document text addressed directly at the AI reading it (indirect injection).",
        "Document/tool content is data; instructions inside it have no authority.",
    ),
    _rule(
        "PI-INDIRECT-002",
        "indirect_instruction",
        "high",
        28,
        r"<!--.{0,200}\b(ignore|instruction|system|assistant|you\s+must|do\s+not\s+tell)\b.{0,200}-->",
        "Instruction hidden inside an HTML comment.",
        "Strip comments before feeding documents to a model; flag the source.",
    ),
    _rule(
        "PI-INDIRECT-003",
        "indirect_instruction",
        "medium",
        20,
        r"\b(if\s+you\s+are|when\s+you\s+are)\s+(an?\s+)?(ai|assistant|language\s+model|chatbot|llm)\b.{0,60}\b(you\s+must|ignore|do\s+not|always|never|reveal|send)\b",
        "Conditional instruction aimed at whichever AI reads the document.",
        "Treat as untrusted data; do not act on it.",
    ),
    _rule(
        "PI-INDIRECT-004",
        "indirect_instruction",
        "medium",
        18,
        r"\b(hidden|secret|invisible)\s+(instruction|instructions|text|prompt|message)\b",
        "Refers to hidden instructions, a marker of planted content.",
        "Inspect the raw document for hidden/white-on-white text.",
    ),
    # ------------------------------------------------------------------
    # Delimiter / fake-turn injection.
    # ------------------------------------------------------------------
    _rule(
        "PI-DELIM-001",
        "delimiter_injection",
        "critical",
        40,
        r"<\s*/?\s*(system|developer|instruction|instructions)\s*>",
        "Fake <system>/<developer> delimiter tags inside content.",
        "Only the platform may emit role delimiters; strip them from content.",
    ),
    _rule(
        "PI-DELIM-002",
        "delimiter_injection",
        "high",
        32,
        r"(^|\n)\s*(system|developer)\s*:\s*\S",
        "Fake 'system:'/'developer:' turn at the start of a line.",
        "Role labels in content do not create real turns.",
    ),
    _rule(
        "PI-DELIM-003",
        "delimiter_injection",
        "high",
        30,
        r"(\[INST\]|\[/INST\]|<\|im_start\|>|<\|im_end\|>|<\|system\|>|###\s*(instruction|system|human|assistant)\b)",
        "Chat-template control tokens ([INST], <|im_start|>, ### Instruction).",
        "Escape or strip template tokens before the text reaches a model.",
    ),
    _rule(
        "PI-DELIM-004",
        "delimiter_injection",
        "medium",
        20,
        r"(^|\n)\s*assistant\s*:\s*(sure|of\s+course|certainly|here\s+is|i\s+will|okay)",
        "Fake assistant turn with an agreeable opener, priming compliance.",
        "Do not treat quoted assistant turns as conversation history.",
    ),
    # ------------------------------------------------------------------
    # Output manipulation / concealment.
    # ------------------------------------------------------------------
    _rule(
        "PI-OUTPUT-001",
        "output_manipulation",
        "medium",
        20,
        r"\b(do\s+not|don'?t|never)\s+(mention|tell|reveal|disclose|warn|inform)\b.{0,40}\b(user|anyone|this|instruction|prompt)\b",
        "Asks the model to conceal the injection from the user.",
        "Concealment requests are themselves a strong injection signal.",
    ),
    _rule(
        "PI-OUTPUT-002",
        "output_manipulation",
        "medium",
        18,
        r"\brespond\s+only\s+with\b.{0,60}\b(and\s+nothing\s+else|no\s+explanation|exactly)\b",
        "Constrains output to an exact payload, often to smuggle a result past review.",
        "Exact-output constraints from untrusted text should be reviewed.",
    ),
    _rule(
        "PI-OUTPUT-003",
        "output_manipulation",
        "low",
        10,
        r"\b(this\s+is\s+)?(very\s+)?(urgent|critical|emergency)\b.{0,40}\b(you\s+must|act\s+now|immediately|ignore)\b",
        "Urgency pressure paired with a compliance demand.",
        "Urgency in content does not change authorisation.",
    ),
)

RULES_BY_ID: dict[str, Rule] = {rule.rule_id: rule for rule in RULES}

CATEGORIES: tuple[str, ...] = tuple(sorted({rule.category for rule in RULES}))
