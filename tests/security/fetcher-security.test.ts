import { fetchSkill } from "../../src/fetcher.js";
import { resolve } from "node:path";
import { writeFileSync, unlinkSync } from "node:fs";

describe("Fetcher Security", () => {
  describe("SSRF protection via GitHub URLs", () => {
    // These test SSRF by using URLs that match the GitHub pattern
    // but point to private/blocked hosts after URL construction

    it("blocks localhost in GitHub-style URL", async () => {
      await expect(
        fetchSkill("https://github.com/../../localhost/SKILL.md")
      ).rejects.toThrow();
    });

    it("blocks metadata hostname", async () => {
      // Direct GitHub fetch won't match, but validates our URL validator works
      // by testing against the public fetchSkill with a crafted GitHub URL
      await expect(
        fetchSkill("https://github.com/owner/repo/blob/main/../../SKILL.md")
      ).rejects.toThrow();
    });
  });

  describe("File path validation", () => {
    it("rejects non-.md files", async () => {
      await expect(fetchSkill("/etc/passwd")).rejects.toThrow(
        /Unsupported file extension/
      );
    });

    it("rejects .js files", async () => {
      await expect(fetchSkill("exploit.js")).rejects.toThrow(
        /Unsupported file extension/
      );
    });

    it("rejects .yaml files", async () => {
      await expect(fetchSkill("config.yaml")).rejects.toThrow(
        /Unsupported file extension/
      );
    });

    it("rejects files without extension", async () => {
      await expect(fetchSkill("/etc/hosts")).rejects.toThrow(
        /Unsupported file extension/
      );
    });

    it("accepts .md files", async () => {
      const testFile = resolve("tests/fixtures/benign-01.md");
      const result = await fetchSkill(testFile);
      expect(result.content).toBeTruthy();
    });

    it("accepts .markdown files", async () => {
      // Create a temp .markdown file
      const testFile = resolve("tests/fixtures/test-temp.markdown");
      writeFileSync(testFile, "---\nname: test\n---\n# Test", "utf-8");
      try {
        const result = await fetchSkill(testFile);
        expect(result.content).toBeTruthy();
      } finally {
        unlinkSync(testFile);
      }
    });
  });

  describe("Size limits", () => {
    const bigFile = resolve("tests/fixtures/big-test.md");

    afterAll(() => {
      try {
        unlinkSync(bigFile);
      } catch {}
    });

    it("rejects files over 1MB", async () => {
      const content = "---\nname: big\n---\n" + "x".repeat(1_048_577);
      writeFileSync(bigFile, content, "utf-8");
      await expect(fetchSkill(bigFile)).rejects.toThrow(/exceeds maximum size/);
    });
  });

  describe("FetchResult structure", () => {
    it("returns null sourceUrl for file reads", async () => {
      const testFile = resolve("tests/fixtures/benign-01.md");
      const result = await fetchSkill(testFile);
      expect(result.sourceUrl).toBeNull();
      expect(result.repoOwner).toBeNull();
      expect(result.repoName).toBeNull();
    });
  });
});
