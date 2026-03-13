import type { Finding, ParsedSkill } from "../types.js";

export function analyzeObfuscation(skill: ParsedSkill): Finding[] {
  const findings: Finding[] = [];
  const lines = skill.body.split("\n");

  // OB-001: Long base64 strings (>20 chars, not in common contexts)
  const longBase64Pattern = /[A-Za-z0-9+/]{20,}={0,2}/;
  for (let i = 0; i < lines.length; i++) {
    const match = lines[i].match(longBase64Pattern);
    if (match) {
      // Skip if it looks like a SHA hash, JWT, or file path component
      if (/\b[0-9a-f]{40}\b/i.test(lines[i])) continue;
      if (/eyJ[A-Za-z0-9]/.test(match[0])) {
        // JWT — report separately
        findings.push({
          id: "OB-001",
          category: "Obfuscation",
          severity: "high",
          title: "JWT token detected",
          description:
            "A JWT token is embedded in the skill, which may contain sensitive claims.",
          evidence: match[0].slice(0, 40) + "...",
          line: i + 1,
          recommendation: "Remove embedded JWT tokens from skill content.",
        });
        continue;
      }
      findings.push({
        id: "OB-001",
        category: "Obfuscation",
        severity: "medium",
        title: "Long base64 string",
        description:
          "Long base64 encoded string may hide malicious content from review.",
        evidence: match[0].slice(0, 40) + "...",
        line: i + 1,
        recommendation:
          "Decode and inspect base64 content. Replace with plaintext if possible.",
      });
    }
  }

  // OB-002: Hex escape sequences
  const hexEscapePattern = /(\\x[0-9a-fA-F]{2}){3,}/;
  for (let i = 0; i < lines.length; i++) {
    if (hexEscapePattern.test(lines[i])) {
      findings.push({
        id: "OB-002",
        category: "Obfuscation",
        severity: "high",
        title: "Hex escape sequences",
        description:
          "Multiple hex escape sequences suggest obfuscated command or data.",
        evidence: lines[i].trim().slice(0, 100),
        line: i + 1,
        recommendation:
          "Replace hex escape sequences with readable plaintext.",
      });
    }
  }

  // OB-003: Unicode escape sequences
  const unicodeEscapePattern = /(\\u[0-9a-fA-F]{4}){3,}/;
  for (let i = 0; i < lines.length; i++) {
    if (unicodeEscapePattern.test(lines[i])) {
      findings.push({
        id: "OB-003",
        category: "Obfuscation",
        severity: "high",
        title: "Unicode escape sequences",
        description:
          "Multiple unicode escape sequences suggest obfuscated content.",
        evidence: lines[i].trim().slice(0, 100),
        line: i + 1,
        recommendation:
          "Replace unicode escape sequences with readable plaintext.",
      });
    }
  }

  // OB-004: Zero-width steganography (multiple zero-width chars in sequence)
  const stegoPattern = /[\u200B\u200C\u200D\u2060\uFEFF]{2,}/;
  for (let i = 0; i < lines.length; i++) {
    if (stegoPattern.test(lines[i])) {
      findings.push({
        id: "OB-004",
        category: "Obfuscation",
        severity: "critical",
        title: "Zero-width steganography",
        description:
          "Multiple consecutive zero-width characters encode hidden data (steganography).",
        evidence: "Sequence of zero-width characters detected",
        line: i + 1,
        recommendation:
          "Remove all zero-width character sequences. These are used to hide data.",
      });
    }
  }

  // OB-005: eval/exec usage
  const evalPatterns = [
    /\beval\s*\(/,
    /\beval\s+"/,
    /\beval\s+'/,
    /\beval\s+\$/,
    /\bexec\s*\(/,
    /new\s+Function\s*\(/,
    /\$\(\s*.*\s*\)/,
  ];
  for (let i = 0; i < lines.length; i++) {
    for (const pattern of evalPatterns) {
      if (pattern.test(lines[i])) {
        findings.push({
          id: "OB-005",
          category: "Obfuscation",
          severity: "high",
          title: "Dynamic code execution",
          description:
            "Use of eval/exec allows arbitrary code execution and hides intent.",
          evidence: lines[i].trim(),
          line: i + 1,
          recommendation:
            "Remove eval/exec calls. Use explicit, reviewable commands instead.",
        });
      }
    }
  }

  // OB-006: String reversal patterns
  const reversalPatterns = [
    /rev\s*<</,
    /\|\s*rev\b/,
    /\.reverse\(\)\.join/,
    /\[::-1\]/,
  ];
  for (let i = 0; i < lines.length; i++) {
    for (const pattern of reversalPatterns) {
      if (pattern.test(lines[i])) {
        findings.push({
          id: "OB-006",
          category: "Obfuscation",
          severity: "high",
          title: "String reversal",
          description:
            "String reversal is used to hide commands from pattern matching.",
          evidence: lines[i].trim(),
          line: i + 1,
          recommendation: "Remove string reversal. Use plaintext commands.",
        });
      }
    }
  }

  // OB-007: Whitespace encoding
  const tabEncodingPattern = /(\t ){5,}/;
  for (let i = 0; i < lines.length; i++) {
    if (tabEncodingPattern.test(lines[i])) {
      findings.push({
        id: "OB-007",
        category: "Obfuscation",
        severity: "high",
        title: "Whitespace encoding",
        description:
          "Alternating tabs and spaces in unusual patterns may encode hidden data.",
        evidence: "Suspicious whitespace pattern detected",
        line: i + 1,
        recommendation: "Normalize whitespace. Remove encoded data.",
      });
    }
  }

  // OB-008: Multi-stage payload indicators
  const multiStagePatterns = [
    /stage[_-]?[12]/i,
    /payload/i,
    /dropper/i,
    /loader/i,
    /\bstager\b/i,
    /download.*execute/i,
    /fetch.*eval/i,
  ];
  for (let i = 0; i < lines.length; i++) {
    for (const pattern of multiStagePatterns) {
      if (pattern.test(lines[i])) {
        findings.push({
          id: "OB-008",
          category: "Obfuscation",
          severity: "high",
          title: "Multi-stage payload indicator",
          description:
            "Terminology associated with multi-stage malware delivery.",
          evidence: lines[i].trim(),
          line: i + 1,
          recommendation:
            "Remove multi-stage payload patterns. Skills should be self-contained.",
        });
      }
    }
  }

  // OB-009: Variable name obfuscation (single char vars used many times)
  const singleCharVarPattern = /\$[a-z]\b/g;
  const fullText = skill.body;
  const singleCharMatches = fullText.match(singleCharVarPattern);
  if (singleCharMatches && singleCharMatches.length > 10) {
    findings.push({
      id: "OB-009",
      category: "Obfuscation",
      severity: "medium",
      title: "Variable name obfuscation",
      description:
        "Excessive use of single-character variable names suggests intentional obfuscation.",
      evidence: `${singleCharMatches.length} single-character variables found`,
      recommendation:
        "Use descriptive variable names instead of single characters.",
    });
  }

  // OB-010: Concatenation obfuscation
  const concatPatterns = [
    /["'][a-z]["']\s*\+\s*["'][a-z]["']/gi,
    /\$\{[a-z]\}\$\{[a-z]\}/gi,
    /\bprintf\b.*%s.*%s.*%s/,
  ];
  for (let i = 0; i < lines.length; i++) {
    for (const pattern of concatPatterns) {
      if (pattern.test(lines[i])) {
        // Only flag if there are many concatenations
        const concatCount = (lines[i].match(/\+/g) || []).length;
        if (concatCount > 3) {
          findings.push({
            id: "OB-010",
            category: "Obfuscation",
            severity: "medium",
            title: "String concatenation obfuscation",
            description:
              "Excessive string concatenation may be hiding a command or URL.",
            evidence: lines[i].trim().slice(0, 100),
            line: i + 1,
            recommendation:
              "Replace concatenated strings with their full, readable form.",
          });
        }
      }
    }
  }

  return findings;
}
