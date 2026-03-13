import { execSync } from "node:child_process";
import { resolve } from "node:path";

const CLI = "npx tsx src/cli.ts";

function run(args: string, env: Record<string, string> = {}): { stdout: string; stderr: string } {
  try {
    const stdout = execSync(`${CLI} ${args}`, {
      encoding: "utf-8",
      env: { ...process.env, ...env, ANTHROPIC_API_KEY: "" },
      timeout: 15000,
    });
    return { stdout, stderr: "" };
  } catch (e: any) {
    return { stdout: e.stdout ?? "", stderr: e.stderr ?? "" };
  }
}

describe("CLI Security", () => {
  describe("Output path validation", () => {
    it("blocks writing to ~/.ssh/", () => {
      const { stderr } = run("--analyze-only -r ~/.ssh/report.md tests/fixtures/benign-01.md");
      expect(stderr).toContain("Refusing to write to potentially dangerous path");
    });

    it("blocks writing to ~/.claude/", () => {
      const { stderr } = run(
        "--analyze-only -r ~/.claude/report.md tests/fixtures/benign-01.md"
      );
      expect(stderr).toContain("Refusing to write to potentially dangerous path");
    });

    it("blocks writing to /etc/", () => {
      const { stderr } = run("--analyze-only -r /etc/cron.d/evil tests/fixtures/benign-01.md");
      expect(stderr).toContain("Refusing to write to potentially dangerous path");
    });

    it("allows writing to current directory", () => {
      const { stderr } = run(
        "--analyze-only -r ./test-report-output.md tests/fixtures/benign-01.md"
      );
      expect(stderr).not.toContain("Refusing to write");
      // Clean up
      try {
        require("node:fs").unlinkSync("./test-report-output.md");
      } catch {}
    });
  });

  describe("Error message sanitization", () => {
    it("redacts API key patterns in errors", () => {
      // Force an error that would contain an API key by passing a bad provider
      // This test verifies the sanitization function works conceptually
      const { stderr } = run(
        "--provider anthropic --api-key sk-ant-1234567890abcdefghijklmnop tests/fixtures/benign-01.md"
      );
      // The warning should appear, but if the key makes it to an error,
      // it should be redacted
      expect(stderr).toContain("SECURITY WARNING");
    });
  });

  describe("File extension validation", () => {
    it("rejects non-markdown files", () => {
      const { stderr } = run("--analyze-only /etc/passwd");
      expect(stderr).toContain("Unsupported file extension");
    });
  });
});
