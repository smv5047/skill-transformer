import matter from "gray-matter";
import type { ParsedSkill, Section, CodeBlock } from "./types.js";

// HIGH-6: Validate frontmatter to prevent prototype pollution and unexpected types.
// Uses Object.create(null) to avoid prototype chain issues.
function sanitizeFrontmatter(
  raw: Record<string, unknown>
): Record<string, unknown> {
  const clean: Record<string, unknown> = Object.create(null);

  for (const [key, value] of Object.entries(raw)) {
    // Block prototype pollution keys
    if (key === "__proto__" || key === "constructor" || key === "prototype") {
      continue;
    }
    // Only allow primitive values — reject nested objects/arrays
    if (
      typeof value === "string" ||
      typeof value === "number" ||
      typeof value === "boolean"
    ) {
      clean[key] = value;
    } else if (value === null || value === undefined) {
      // Skip nullish
    } else if (Array.isArray(value)) {
      // Allow arrays of primitives (e.g., allowed-tools lists)
      const safeArray = value.filter(
        (v) =>
          typeof v === "string" || typeof v === "number" || typeof v === "boolean"
      );
      if (safeArray.length > 0) {
        clean[key] = safeArray;
      }
    } else {
      // Flatten objects to their string representation as a safety measure
      clean[key] = String(value);
    }
  }

  return clean;
}

export function parseSkill(raw: string): ParsedSkill {
  // HIGH-6: gray-matter v4 uses js-yaml safeLoad by default (no code execution).
  // We rely on this and validate the output shape via sanitizeFrontmatter.
  const { data: rawFrontmatter, content: body } = matter(raw);

  const frontmatter = sanitizeFrontmatter(
    rawFrontmatter as Record<string, unknown>
  );

  const sections = extractSections(body);
  const codeBlocks = extractCodeBlocks(body);
  const urls = extractUrls(body);

  return { frontmatter, body, sections, codeBlocks, urls };
}

function extractSections(body: string): Section[] {
  const sections: Section[] = [];
  const lines = body.split("\n");

  let currentSection: Section | null = null;
  const contentLines: string[] = [];

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const headerMatch = line.match(/^(#{1,6})\s+(.+)$/);

    if (headerMatch) {
      if (currentSection) {
        currentSection.content = contentLines.join("\n").trim();
        sections.push(currentSection);
        contentLines.length = 0;
      }
      currentSection = {
        level: headerMatch[1].length,
        title: headerMatch[2],
        content: "",
        line: i + 1,
      };
    } else if (currentSection) {
      contentLines.push(line);
    }
  }

  if (currentSection) {
    currentSection.content = contentLines.join("\n").trim();
    sections.push(currentSection);
  }

  return sections;
}

function extractCodeBlocks(body: string): CodeBlock[] {
  const blocks: CodeBlock[] = [];
  const lines = body.split("\n");

  let inBlock = false;
  let language = "";
  let blockLines: string[] = [];
  let blockStart = 0;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];

    if (!inBlock && line.match(/^```(\w*)/)) {
      inBlock = true;
      language = line.match(/^```(\w*)/)?.[1] ?? "";
      blockLines = [];
      blockStart = i + 1;
    } else if (inBlock && line.match(/^```\s*$/)) {
      blocks.push({
        language,
        content: blockLines.join("\n"),
        line: blockStart,
      });
      inBlock = false;
    } else if (inBlock) {
      blockLines.push(line);
    }
  }

  return blocks;
}

function extractUrls(body: string): string[] {
  const urlPattern = /https?:\/\/[^\s)>\]"'`]+/g;
  const matches = body.match(urlPattern) ?? [];
  return [...new Set(matches)];
}
