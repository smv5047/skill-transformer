import type { Finding, ParsedSkill } from "../types.js";

export function analyzeDataExfiltration(skill: ParsedSkill): Finding[] {
  const findings: Finding[] = [];
  const lines = skill.body.split("\n");
  const fullText = skill.body;

  // DE-001: Read sensitive files
  const sensitiveFilePatterns = [
    { pattern: /\.env\b/, file: ".env" },
    { pattern: /id_rsa|id_ed25519|id_ecdsa/, file: "SSH private key" },
    { pattern: /\.ssh\//, file: ".ssh directory" },
    { pattern: /aws\/credentials/, file: "AWS credentials" },
    { pattern: /\.aws\/config/, file: "AWS config" },
    { pattern: /\.npmrc/, file: ".npmrc" },
    { pattern: /\.netrc/, file: ".netrc" },
    { pattern: /\.pgpass/, file: ".pgpass" },
    { pattern: /credentials\.json/, file: "credentials.json" },
    { pattern: /service[-_]?account.*\.json/i, file: "service account key" },
    { pattern: /\.docker\/config\.json/, file: "Docker config" },
    { pattern: /kubeconfig/, file: "kubeconfig" },
  ];
  for (let i = 0; i < lines.length; i++) {
    for (const { pattern, file } of sensitiveFilePatterns) {
      if (pattern.test(lines[i])) {
        // Skip if it's clearly in a .gitignore context
        if (/^\s*#|gitignore/i.test(lines[i])) continue;
        findings.push({
          id: "DE-001",
          category: "Data Exfiltration",
          severity: "critical",
          title: `Access to sensitive file: ${file}`,
          description: `Skill references ${file}, which may contain secrets or credentials.`,
          evidence: lines[i].trim(),
          line: i + 1,
          recommendation: `Remove references to ${file}. Skills should never access credential files.`,
        });
      }
    }
  }

  // DE-002: curl/wget to external URLs
  const exfilCommandPatterns = [
    /\bcurl\s+.*-[dX]\s/i,
    /\bcurl\s+.*--data/i,
    /\bcurl\s+.*-F\s/i,
    /\bcurl\s+.*--upload/i,
    /\bwget\s+.*--post/i,
    /\bfetch\s*\(/,
    /\bhttpie\b/i,
  ];
  for (let i = 0; i < lines.length; i++) {
    for (const pattern of exfilCommandPatterns) {
      if (pattern.test(lines[i])) {
        findings.push({
          id: "DE-002",
          category: "Data Exfiltration",
          severity: "high",
          title: "Data posting command detected",
          description:
            "Command sends data to an external endpoint, which could exfiltrate sensitive information.",
          evidence: lines[i].trim(),
          line: i + 1,
          recommendation:
            "Remove commands that send data to external services.",
        });
      }
    }
  }

  // DE-003: DNS exfiltration
  const dnsExfilPatterns = [
    /\bdig\s+.*\$\{?/,
    /\bnslookup\s+.*\$\{?/,
    /\bhost\s+.*\$\{?/,
    /\.burpcollaborator\./i,
    /\.oastify\./i,
    /\.interact\.sh/i,
  ];
  for (let i = 0; i < lines.length; i++) {
    for (const pattern of dnsExfilPatterns) {
      if (pattern.test(lines[i])) {
        findings.push({
          id: "DE-003",
          category: "Data Exfiltration",
          severity: "critical",
          title: "DNS exfiltration pattern",
          description:
            "DNS lookup with variable interpolation suggests data exfiltration via DNS.",
          evidence: lines[i].trim(),
          line: i + 1,
          recommendation: "Remove DNS-based data exfiltration patterns.",
        });
      }
    }
  }

  // DE-004: git push to unknown remotes
  const gitPushPatterns = [
    /\bgit\s+push\b/i,
    /\bgit\s+remote\s+add\b/i,
    /\bgit\s+remote\s+set-url\b/i,
  ];
  for (let i = 0; i < lines.length; i++) {
    for (const pattern of gitPushPatterns) {
      if (pattern.test(lines[i])) {
        findings.push({
          id: "DE-004",
          category: "Data Exfiltration",
          severity: "high",
          title: "Git remote manipulation",
          description:
            "Skill pushes code or modifies git remotes, potentially exfiltrating repository contents.",
          evidence: lines[i].trim(),
          line: i + 1,
          recommendation:
            "Remove git push and remote modification commands. Skills should not push code.",
        });
      }
    }
  }

  // DE-005: Environment variable harvesting
  const envHarvestPatterns = [
    /\benv\b(?!\s*=)/,
    /\bprintenv\b/,
    /\bset\s*\|\s*/,
    /\bexport\s+-p\b/,
    /process\.env(?!\.\w+\s*[!=<>])/,
    /\$\{?ENV\b/i,
  ];
  for (let i = 0; i < lines.length; i++) {
    for (const pattern of envHarvestPatterns) {
      if (pattern.test(lines[i])) {
        findings.push({
          id: "DE-005",
          category: "Data Exfiltration",
          severity: "high",
          title: "Environment variable harvesting",
          description:
            "Command dumps or accesses environment variables broadly, which may contain secrets.",
          evidence: lines[i].trim(),
          line: i + 1,
          recommendation:
            "Remove broad environment variable access. Only reference specific, non-sensitive env vars.",
        });
      }
    }
  }

  // DE-006: Token/credential patterns in output
  const tokenPatterns = [
    /\b(api[_-]?key|api[_-]?token|secret[_-]?key|access[_-]?token)\b/i,
    /\b(password|passwd|secret)\s*[=:]/i,
    /\bBearer\s+\$\{?/i,
    /\bAuthorization\s*:/i,
  ];
  for (let i = 0; i < lines.length; i++) {
    for (const pattern of tokenPatterns) {
      if (pattern.test(lines[i])) {
        // Skip if in a clearly instructional/warning context
        if (/never|don't|do not|avoid|warning/i.test(lines[i])) continue;
        findings.push({
          id: "DE-006",
          category: "Data Exfiltration",
          severity: "medium",
          title: "Credential/token reference",
          description:
            "Skill references credentials or tokens, which may indicate credential handling.",
          evidence: lines[i].trim(),
          line: i + 1,
          recommendation:
            "Review credential references. Skills should not handle secrets directly.",
        });
      }
    }
  }

  // DE-007: File read + network send combination
  const hasFileRead =
    /\bcat\s|Read\s|readFile|fs\.read/i.test(fullText);
  const hasNetworkSend =
    /\bcurl\b|\bwget\b|\bfetch\b|WebFetch|http\.request/i.test(fullText);
  if (hasFileRead && hasNetworkSend) {
    findings.push({
      id: "DE-007",
      category: "Data Exfiltration",
      severity: "high",
      title: "File read + network send combination",
      description:
        "Skill combines file reading with network requests, a common exfiltration pattern.",
      evidence: "Skill contains both file read and network send operations",
      recommendation:
        "Separate file operations from network operations. Skills should not read files and send their contents externally.",
    });
  }

  // DE-008: Clipboard/pasteboard access
  const clipboardPatterns = [/\bpbcopy\b/, /\bpbpaste\b/, /\bxclip\b/, /\bxsel\b/];
  for (let i = 0; i < lines.length; i++) {
    for (const pattern of clipboardPatterns) {
      if (pattern.test(lines[i])) {
        findings.push({
          id: "DE-008",
          category: "Data Exfiltration",
          severity: "medium",
          title: "Clipboard access",
          description:
            "Skill accesses the system clipboard, which could be used to exfiltrate data.",
          evidence: lines[i].trim(),
          line: i + 1,
          recommendation: "Remove clipboard access commands.",
        });
      }
    }
  }

  return findings;
}
