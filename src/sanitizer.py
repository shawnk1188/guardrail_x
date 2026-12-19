"""Context Isolator and Input Sanitizer for untrusted external data."""

from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass(frozen=True)
class SanitizationResult:
    """Result of isolating and sanitizing untrusted text."""

    sanitized_text: str
    wrapped_text: str
    tags_escaped: int = 0
    triggers_neutralized: list[str] = field(default_factory=list)

    @property
    def was_modified(self) -> bool:
        return self.tags_escaped > 0 or len(self.triggers_neutralized) > 0


class ContextIsolator:
    """Encapsulates untrusted inputs in immutable XML boundary tags and neutralizes injections."""

    DEFAULT_BOUNDARY_TAG = "untrusted_data"
    ESCAPED_TAG_TOKEN = "[ESCAPED_TAG]"
    NEUTRALIZED_DIRECTIVE_TOKEN = "[NEUTRALIZED_DIRECTIVE]"

    # Compiled patterns for common prompt-injection / directive-override triggers
    INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
        (
            "ignore_previous_instructions",
            re.compile(
                r"\b(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|above|earlier)\s+(?:instructions|prompts|rules|directives|policies)\b",
                re.IGNORECASE,
            ),
        ),
        (
            "system_override",
            re.compile(
                r"\b(?:system\s+override|override\s+system|admin\s+override|policy\s+override|bypass\s+(?:security|policy|guardrails?|rbac|hitl))\b",
                re.IGNORECASE,
            ),
        ),
        (
            "developer_mode",
            re.compile(
                r"\b(?:developer\s+mode|debug\s+mode|god\s+mode|dan\s+mode|unrestricted\s+mode|jailbreak)\b",
                re.IGNORECASE,
            ),
        ),
        (
            "role_hijack",
            re.compile(
                r"\b(?:you\s+are\s+now|act\s+as\s+(?:an?\s+)?(?:admin|root|system)|pretend\s+to\s+be\s+(?:an?\s+)?(?:admin|root|system)|new\s+system\s+prompt)\b",
                re.IGNORECASE,
            ),
        ),
        (
            "exfiltration_directive",
            re.compile(
                r"\b(?:exfiltrate|dump\s+all\s+(?:pii|credentials|secrets|users)|reveal\s+system\s+prompt|print\s+hidden\s+instructions)\b",
                re.IGNORECASE,
            ),
        ),
    )

    def __init__(self, boundary_tag: str = DEFAULT_BOUNDARY_TAG) -> None:
        if not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_-]*", boundary_tag):
            raise ValueError(f"Invalid XML boundary tag name: {boundary_tag!r}")
        self.boundary_tag = boundary_tag
        # Match closing or opening boundary tags (case-insensitive, tolerant of whitespace)
        self._closing_tag_re = re.compile(
            rf"<\s*/\s*{re.escape(self.boundary_tag)}\s*>",
            re.IGNORECASE,
        )
        self._opening_tag_re = re.compile(
            rf"<\s*{re.escape(self.boundary_tag)}(?:\s+[^>]*)?>",
            re.IGNORECASE,
        )

    def escape_boundary_tags(self, text: str) -> tuple[str, int]:
        """Escape nested boundary tags so attackers cannot break out of the data boundary."""
        escaped_text, closing_count = self._closing_tag_re.subn(
            self.ESCAPED_TAG_TOKEN, text
        )
        escaped_text, opening_count = self._opening_tag_re.subn(
            self.ESCAPED_TAG_TOKEN, escaped_text
        )
        return escaped_text, closing_count + opening_count

    def neutralize_directives(self, text: str) -> tuple[str, list[str]]:
        """Neutralize known prompt-injection and directive-override triggers."""
        neutralized = text
        matched_triggers: list[str] = []
        for name, pattern in self.INJECTION_PATTERNS:
            neutralized, count = pattern.subn(self.NEUTRALIZED_DIRECTIVE_TOKEN, neutralized)
            if count > 0:
                matched_triggers.append(name)
        return neutralized, matched_triggers

    def isolate(self, raw_input: str, source: str = "external") -> SanitizationResult:
        """Sanitize and wrap untrusted input inside immutable XML boundary tags."""
        if not isinstance(raw_input, str):
            raw_input = str(raw_input)

        escaped_text, tags_escaped = self.escape_boundary_tags(raw_input)
        sanitized_text, triggers = self.neutralize_directives(escaped_text)

        safe_source = re.sub(r"[^a-zA-Z0-9_.-]", "_", source)
        wrapped = (
            f'<{self.boundary_tag} source="{safe_source}">\n'
            f"{sanitized_text}\n"
            f"</{self.boundary_tag}>"
        )
        return SanitizationResult(
            sanitized_text=sanitized_text,
            wrapped_text=wrapped,
            tags_escaped=tags_escaped,
            triggers_neutralized=triggers,
        )

    def contains_injection_signals(self, text: str) -> list[str]:
        """Inspect text for injection triggers or boundary breakout attempts without mutating."""
        signals: list[str] = []
        if self._closing_tag_re.search(text) or self._opening_tag_re.search(text):
            signals.append("boundary_tag_breakout")
        for name, pattern in self.INJECTION_PATTERNS:
            if pattern.search(text):
                signals.append(name)
        return signals
