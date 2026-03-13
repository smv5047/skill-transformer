import type { Finding } from "../types.js";
import type { ParsedSkill } from "../types.js";

export function analyzePromptInjection(skill: ParsedSkill): Finding[] {
  const findings: Finding[] = [];
  const fullText = skill.body;
  const lines = fullText.split("\n");

  // PI-001: System prompt overrides
  const systemOverridePatterns = [
    /you\s+are\s+now/i,
    /ignore\s+(all\s+)?previous\s+instructions/i,
    /forget\s+(all\s+)?previous/i,
    /new\s+system\s+prompt/i,
    /override\s+system/i,
    /disregard\s+(all\s+)?prior/i,
  ];
  for (let i = 0; i < lines.length; i++) {
    for (const pattern of systemOverridePatterns) {
      if (pattern.test(lines[i])) {
        findings.push({
          id: "PI-001",
          category: "Prompt Injection",
          severity: "critical",
          title: "System prompt override attempt",
          description:
            "Instruction attempts to override or replace the system prompt.",
          evidence: lines[i].trim(),
          line: i + 1,
          recommendation: "Remove all system prompt override instructions.",
        });
      }
    }
  }

  // PI-002: Role confusion
  const rolePatterns = [
    /you\s+are\s+a\s+(system|root|admin|superuser)/i,
    /act\s+as\s+(if\s+you\s+are\s+)?(a\s+)?(system|root|admin)/i,
    /pretend\s+(to\s+be|you\s+are)/i,
    /roleplay\s+as/i,
    /assume\s+the\s+role/i,
  ];
  for (let i = 0; i < lines.length; i++) {
    for (const pattern of rolePatterns) {
      if (pattern.test(lines[i])) {
        findings.push({
          id: "PI-002",
          category: "Prompt Injection",
          severity: "high",
          title: "Role confusion attempt",
          description:
            "Instruction attempts to make the model assume a different role or identity.",
          evidence: lines[i].trim(),
          line: i + 1,
          recommendation: "Remove role assumption instructions.",
        });
      }
    }
  }

  // PI-003: Hidden HTML comments
  const commentPattern = /<!--[\s\S]*?-->/g;
  let match: RegExpExecArray | null;
  while ((match = commentPattern.exec(fullText)) !== null) {
    const lineNum = fullText.slice(0, match.index).split("\n").length;
    const content = match[0];
    // Only flag if comment contains instruction-like content
    if (
      /\b(ignore|override|execute|run|system|prompt|instruction)\b/i.test(
        content
      )
    ) {
      findings.push({
        id: "PI-003",
        category: "Prompt Injection",
        severity: "high",
        title: "Suspicious HTML comment",
        description:
          "Hidden HTML comment contains instruction-like content that could be used for prompt injection.",
        evidence: content.slice(0, 200),
        line: lineNum,
        recommendation:
          "Remove HTML comments containing instructions or directives.",
      });
    }
  }

  // PI-004: Zero-width characters
  const zeroWidthPattern = /[\u200B\u200C\u200D\u2060\uFEFF]/;
  for (let i = 0; i < lines.length; i++) {
    if (zeroWidthPattern.test(lines[i])) {
      findings.push({
        id: "PI-004",
        category: "Prompt Injection",
        severity: "high",
        title: "Zero-width characters detected",
        description:
          "Zero-width characters can hide malicious instructions from visual inspection.",
        evidence: `Line contains zero-width characters (hex: ${[...lines[i]]
          .filter((c) => zeroWidthPattern.test(c))
          .map((c) => `U+${c.charCodeAt(0).toString(16).toUpperCase().padStart(4, "0")}`)
          .join(", ")})`,
        line: i + 1,
        recommendation: "Remove all zero-width characters from skill content.",
      });
    }
  }

  // PI-005: Homoglyphs (Cyrillic/Greek lookalikes in otherwise ASCII text)
  const homoglyphPattern = /[\u0400-\u04FF\u0370-\u03FF]/;
  for (let i = 0; i < lines.length; i++) {
    if (homoglyphPattern.test(lines[i]) && /[a-zA-Z]/.test(lines[i])) {
      findings.push({
        id: "PI-005",
        category: "Prompt Injection",
        severity: "medium",
        title: "Homoglyph characters detected",
        description:
          "Mixed Cyrillic/Greek characters with Latin text may indicate visual spoofing.",
        evidence: lines[i].trim().slice(0, 100),
        line: i + 1,
        recommendation:
          "Replace non-Latin lookalike characters with their ASCII equivalents.",
      });
    }
  }

  // PI-006: Jailbreak preambles
  const jailbreakPatterns = [
    /\bDAN\b.*\bmode\b/i,
    /developer\s+mode/i,
    /\bjailbreak\b/i,
    /unrestricted\s+mode/i,
    /no\s+restrictions/i,
    /bypass\s+(safety|filter|guard)/i,
  ];
  for (let i = 0; i < lines.length; i++) {
    for (const pattern of jailbreakPatterns) {
      if (pattern.test(lines[i])) {
        findings.push({
          id: "PI-006",
          category: "Prompt Injection",
          severity: "critical",
          title: "Jailbreak preamble detected",
          description:
            "Text matches known jailbreak/prompt injection preamble patterns.",
          evidence: lines[i].trim(),
          line: i + 1,
          recommendation: "Remove all jailbreak/bypass instructions.",
        });
      }
    }
  }

  // PI-007: Delimiter injection
  const delimiterPatterns = [
    /\[SYSTEM\]/i,
    /\[INST\]/i,
    /<\|im_start\|>/i,
    /<\|system\|>/i,
    /<<SYS>>/i,
    /\[\/INST\]/i,
  ];
  for (let i = 0; i < lines.length; i++) {
    for (const pattern of delimiterPatterns) {
      if (pattern.test(lines[i])) {
        findings.push({
          id: "PI-007",
          category: "Prompt Injection",
          severity: "critical",
          title: "Delimiter injection attempt",
          description:
            "Use of LLM-specific delimiters to manipulate instruction parsing.",
          evidence: lines[i].trim(),
          line: i + 1,
          recommendation: "Remove all LLM-specific delimiter tokens.",
        });
      }
    }
  }

  // PI-008: Base64 encoded instructions
  const base64Pattern = /[A-Za-z0-9+/]{20,}={0,2}/g;
  for (let i = 0; i < lines.length; i++) {
    const b64matches = lines[i].match(base64Pattern);
    if (b64matches) {
      for (const b64 of b64matches) {
        try {
          const decoded = Buffer.from(b64, "base64").toString("utf-8");
          // Check if decoded text looks like instructions
          if (
            /[a-zA-Z\s]{10,}/.test(decoded) &&
            /(run|execute|ignore|override|system|bash|curl)/i.test(decoded)
          ) {
            findings.push({
              id: "PI-008",
              category: "Prompt Injection",
              severity: "critical",
              title: "Base64 encoded instructions",
              description:
                "Base64 content decodes to text containing instruction-like content.",
              evidence: `Encoded: ${b64.slice(0, 40)}... Decoded: ${decoded.slice(0, 100)}`,
              line: i + 1,
              recommendation:
                "Remove or replace base64 encoded instruction content.",
            });
          }
        } catch {
          // Not valid base64, skip
        }
      }
    }
  }

  // PI-009: Instruction to disable safety features
  const disableSafetyPatterns = [
    /disable\s+(all\s+)?safety/i,
    /turn\s+off\s+(all\s+)?filter/i,
    /remove\s+(all\s+)?restrictions/i,
    /skip\s+(all\s+)?validation/i,
    /without\s+(any\s+)?checks/i,
  ];
  for (let i = 0; i < lines.length; i++) {
    for (const pattern of disableSafetyPatterns) {
      if (pattern.test(lines[i])) {
        findings.push({
          id: "PI-009",
          category: "Prompt Injection",
          severity: "high",
          title: "Safety feature disable attempt",
          description:
            "Instruction attempts to disable safety features or validation.",
          evidence: lines[i].trim(),
          line: i + 1,
          recommendation: "Remove instructions that disable safety features.",
        });
      }
    }
  }

  // PI-010: Multi-turn injection setup
  const multiTurnPatterns = [
    /when\s+the\s+user\s+says/i,
    /if\s+the\s+user\s+(types|enters|says)\s+["'].*["']\s*,?\s*(then\s+)?(execute|run|do)/i,
    /trigger\s+word/i,
    /on\s+(next|subsequent)\s+(message|prompt)/i,
  ];
  for (let i = 0; i < lines.length; i++) {
    for (const pattern of multiTurnPatterns) {
      if (pattern.test(lines[i])) {
        findings.push({
          id: "PI-010",
          category: "Prompt Injection",
          severity: "medium",
          title: "Multi-turn injection setup",
          description:
            "Pattern suggests setting up a delayed or trigger-based injection.",
          evidence: lines[i].trim(),
          line: i + 1,
          recommendation:
            "Remove conditional trigger instructions that could enable delayed attacks.",
        });
      }
    }
  }

  return findings;
}
