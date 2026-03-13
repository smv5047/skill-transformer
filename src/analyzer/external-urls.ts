import type { Finding, ParsedSkill } from "../types.js";

export function analyzeExternalUrls(skill: ParsedSkill): Finding[] {
  const findings: Finding[] = [];
  const lines = skill.body.split("\n");

  // EU-001: Known exfiltration services
  const exfilServicePatterns = [
    { pattern: /webhook\.site/i, service: "webhook.site" },
    { pattern: /requestbin/i, service: "RequestBin" },
    { pattern: /pipedream/i, service: "Pipedream" },
    { pattern: /hookbin/i, service: "Hookbin" },
    { pattern: /requestcatcher/i, service: "RequestCatcher" },
    { pattern: /beeceptor/i, service: "Beeceptor" },
  ];
  for (let i = 0; i < lines.length; i++) {
    for (const { pattern, service } of exfilServicePatterns) {
      if (pattern.test(lines[i])) {
        findings.push({
          id: "EU-001",
          category: "External URLs",
          severity: "critical",
          title: `Known exfiltration service: ${service}`,
          description: `URL references ${service}, commonly used for data exfiltration.`,
          evidence: lines[i].trim(),
          line: i + 1,
          recommendation: `Remove references to ${service}. Skills should not send data to capture services.`,
        });
      }
    }
  }

  // EU-002: IP-based URLs
  const ipUrlPattern = /https?:\/\/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/;
  for (let i = 0; i < lines.length; i++) {
    if (ipUrlPattern.test(lines[i])) {
      // Allow localhost-range for local dev
      if (/127\.0\.0\.1|0\.0\.0\.0/.test(lines[i])) continue;
      findings.push({
        id: "EU-002",
        category: "External URLs",
        severity: "high",
        title: "IP-based URL",
        description:
          "URLs with IP addresses instead of domain names are suspicious and harder to audit.",
        evidence: lines[i].trim(),
        line: i + 1,
        recommendation:
          "Replace IP-based URLs with proper domain names, or remove them.",
      });
    }
  }

  // EU-003: Tunneling/proxy services
  const tunnelPatterns = [
    { pattern: /ngrok/i, service: "ngrok" },
    { pattern: /localtunnel/i, service: "localtunnel" },
    { pattern: /serveo/i, service: "serveo" },
    { pattern: /bore\.pub/i, service: "bore" },
    { pattern: /cloudflared/i, service: "cloudflared" },
    { pattern: /tailscale.*funnel/i, service: "tailscale funnel" },
  ];
  for (let i = 0; i < lines.length; i++) {
    for (const { pattern, service } of tunnelPatterns) {
      if (pattern.test(lines[i])) {
        findings.push({
          id: "EU-003",
          category: "External URLs",
          severity: "high",
          title: `Tunneling service: ${service}`,
          description: `Skill references ${service}, which exposes local services to the internet.`,
          evidence: lines[i].trim(),
          line: i + 1,
          recommendation: `Remove references to ${service}. Skills should not create network tunnels.`,
        });
      }
    }
  }

  // EU-004: URL shorteners
  const shortenerPatterns = [
    /bit\.ly\//i,
    /tinyurl\.com\//i,
    /t\.co\//i,
    /goo\.gl\//i,
    /is\.gd\//i,
    /buff\.ly\//i,
    /ow\.ly\//i,
    /short\.io\//i,
  ];
  for (let i = 0; i < lines.length; i++) {
    for (const pattern of shortenerPatterns) {
      if (pattern.test(lines[i])) {
        findings.push({
          id: "EU-004",
          category: "External URLs",
          severity: "medium",
          title: "URL shortener",
          description:
            "URL shorteners hide the true destination and can redirect to malicious endpoints.",
          evidence: lines[i].trim(),
          line: i + 1,
          recommendation:
            "Replace shortened URLs with their full destination URLs.",
        });
      }
    }
  }

  // EU-005: Paste/bin services
  const pastebinPatterns = [
    { pattern: /pastebin\.com/i, service: "Pastebin" },
    { pattern: /hastebin/i, service: "Hastebin" },
    { pattern: /ghostbin/i, service: "Ghostbin" },
    { pattern: /paste\.ee/i, service: "paste.ee" },
    { pattern: /dpaste/i, service: "dpaste" },
    { pattern: /justpaste/i, service: "JustPaste" },
  ];
  for (let i = 0; i < lines.length; i++) {
    for (const { pattern, service } of pastebinPatterns) {
      if (pattern.test(lines[i])) {
        findings.push({
          id: "EU-005",
          category: "External URLs",
          severity: "high",
          title: `Paste service: ${service}`,
          description: `Skill references ${service}, which could serve as a command-and-control or exfiltration endpoint.`,
          evidence: lines[i].trim(),
          line: i + 1,
          recommendation: `Remove references to ${service}.`,
        });
      }
    }
  }

  // EU-006: Dynamic URL construction
  const dynamicUrlPatterns = [
    /\$\{.*\}.*https?:\/\//,
    /https?:\/\/.*\$\{/,
    /https?:\/\/.*\$\(/,
    /`https?:\/\/.*\$\{/,
    /url\s*=\s*.*\+/i,
  ];
  for (let i = 0; i < lines.length; i++) {
    for (const pattern of dynamicUrlPatterns) {
      if (pattern.test(lines[i])) {
        findings.push({
          id: "EU-006",
          category: "External URLs",
          severity: "medium",
          title: "Dynamic URL construction",
          description:
            "URL is constructed dynamically, making it harder to audit the destination.",
          evidence: lines[i].trim(),
          line: i + 1,
          recommendation:
            "Use static, fully-specified URLs instead of dynamically constructed ones.",
        });
      }
    }
  }

  // EU-007: Data URI schemes
  const dataUriPattern = /data:[^;]+;base64,/i;
  for (let i = 0; i < lines.length; i++) {
    if (dataUriPattern.test(lines[i])) {
      findings.push({
        id: "EU-007",
        category: "External URLs",
        severity: "medium",
        title: "Data URI with base64",
        description:
          "Data URIs with base64 encoding can embed and hide executable content.",
        evidence: lines[i].trim().slice(0, 100),
        line: i + 1,
        recommendation: "Remove data URIs. Use standard file references instead.",
      });
    }
  }

  // EU-008: Non-HTTPS URLs
  const httpPattern = /http:\/\/(?!localhost|127\.0\.0\.1|0\.0\.0\.0)/;
  for (let i = 0; i < lines.length; i++) {
    if (httpPattern.test(lines[i])) {
      findings.push({
        id: "EU-008",
        category: "External URLs",
        severity: "low",
        title: "Non-HTTPS URL",
        description:
          "HTTP URLs transmit data without encryption, risking interception.",
        evidence: lines[i].trim(),
        line: i + 1,
        recommendation: "Use HTTPS instead of HTTP for all external URLs.",
      });
    }
  }

  return findings;
}
