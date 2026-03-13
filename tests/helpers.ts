import type { ParsedSkill } from "../src/types.js";

/**
 * Create a minimal ParsedSkill from raw markdown body text.
 * Useful for testing analyzers without needing full parsing.
 */
export function makeSkill(
  body: string,
  frontmatter: Record<string, unknown> = {}
): ParsedSkill {
  const lines = body.split("\n");
  const sections = [];
  for (let i = 0; i < lines.length; i++) {
    const m = lines[i].match(/^(#{1,6})\s+(.+)$/);
    if (m) {
      sections.push({ level: m[1].length, title: m[2], content: "", line: i + 1 });
    }
  }

  const codeBlocks: ParsedSkill["codeBlocks"] = [];
  const urlPattern = /https?:\/\/[^\s)>\]"'`]+/g;
  const urls = [...new Set(body.match(urlPattern) ?? [])];

  return { frontmatter, body, sections, codeBlocks, urls };
}
