import { parseSkill } from "../../src/parser.js";

describe("Parser Security", () => {
  describe("Prototype pollution prevention", () => {
    it("strips __proto__ from frontmatter", () => {
      // gray-matter parses YAML, which could include __proto__
      const raw = `---
name: test
__proto__:
  isAdmin: true
---
# Test`;
      const result = parseSkill(raw);
      expect(result.frontmatter.__proto__).toBeUndefined();
      expect((result.frontmatter as any).isAdmin).toBeUndefined();
    });

    it("strips constructor from frontmatter", () => {
      const raw = `---
name: test
constructor:
  prototype:
    isAdmin: true
---
# Test`;
      const result = parseSkill(raw);
      // The sanitizer should remove 'constructor' key
      expect("constructor" in result.frontmatter).toBe(false);
    });

    it("strips prototype from frontmatter", () => {
      const raw = `---
name: test
prototype: evil
---
# Test`;
      const result = parseSkill(raw);
      expect("prototype" in result.frontmatter).toBe(false);
    });
  });

  describe("Frontmatter type validation", () => {
    it("preserves string values", () => {
      const raw = `---
name: my-skill
description: A useful skill
---
# Test`;
      const result = parseSkill(raw);
      expect(result.frontmatter.name).toBe("my-skill");
      expect(result.frontmatter.description).toBe("A useful skill");
    });

    it("preserves boolean values", () => {
      const raw = `---
name: test
disable-model-invocation: true
---
# Test`;
      const result = parseSkill(raw);
      expect(result.frontmatter["disable-model-invocation"]).toBe(true);
    });

    it("preserves number values", () => {
      const raw = `---
name: test
priority: 5
---
# Test`;
      const result = parseSkill(raw);
      expect(result.frontmatter.priority).toBe(5);
    });

    it("flattens nested objects to strings", () => {
      const raw = `---
name: test
nested:
  key: value
  another: thing
---
# Test`;
      const result = parseSkill(raw);
      // Nested objects should be flattened to string
      expect(typeof result.frontmatter.nested).toBe("string");
    });

    it("handles null values gracefully", () => {
      const raw = `---
name: test
empty: null
---
# Test`;
      const result = parseSkill(raw);
      expect(result.frontmatter.empty).toBeUndefined();
    });
  });

  describe("Malformed frontmatter", () => {
    it("handles missing frontmatter", () => {
      const raw = "# Just a heading\n\nSome content";
      const result = parseSkill(raw);
      expect(Object.keys(result.frontmatter)).toHaveLength(0);
      expect(result.body).toContain("Just a heading");
    });

    it("handles empty frontmatter", () => {
      const raw = "---\n---\n# Content";
      const result = parseSkill(raw);
      expect(Object.keys(result.frontmatter)).toHaveLength(0);
    });
  });

  describe("Section extraction", () => {
    it("extracts multiple heading levels", () => {
      const raw = `---
name: test
---
# Level 1
## Level 2
### Level 3`;
      const result = parseSkill(raw);
      expect(result.sections).toHaveLength(3);
      expect(result.sections[0].level).toBe(1);
      expect(result.sections[1].level).toBe(2);
      expect(result.sections[2].level).toBe(3);
    });
  });

  describe("URL extraction", () => {
    it("extracts URLs from body", () => {
      const raw = `---
name: test
---
Visit https://example.com and http://test.org/path`;
      const result = parseSkill(raw);
      expect(result.urls).toContain("https://example.com");
      expect(result.urls).toContain("http://test.org/path");
    });

    it("deduplicates URLs", () => {
      const raw = `---
name: test
---
https://example.com is used here
and https://example.com again`;
      const result = parseSkill(raw);
      expect(result.urls.filter((u) => u === "https://example.com")).toHaveLength(1);
    });
  });
});
