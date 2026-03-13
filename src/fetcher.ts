import { readFileSync, realpathSync } from "node:fs";
import { resolve, extname } from "node:path";

// Max content size: 1 MB for skill files, 100 KB for DeepWiki context
const MAX_SKILL_SIZE = 1_048_576;
const MAX_DEEPWIKI_SIZE = 102_400;
const FETCH_TIMEOUT_MS = 10_000;
const DEEPWIKI_TIMEOUT_MS = 5_000;
const MAX_REDIRECTS = 5;

export interface FetchResult {
  content: string;
  sourceUrl: string | null;
  repoOwner: string | null;
  repoName: string | null;
}

export async function fetchSkill(source: string): Promise<FetchResult> {
  if (source === "-") {
    return readFromStdin();
  }

  if (isGitHubUrl(source)) {
    return fetchFromGitHub(source);
  }

  return readFromFile(source);
}

function isGitHubUrl(source: string): boolean {
  return /^https?:\/\/(www\.)?github\.com\//i.test(source);
}

// CRITICAL-3: Bounded stdin read
async function readFromStdin(): Promise<FetchResult> {
  const chunks: Buffer[] = [];
  let totalSize = 0;

  for await (const chunk of process.stdin) {
    const buf = chunk as Buffer;
    totalSize += buf.length;
    if (totalSize > MAX_SKILL_SIZE) {
      throw new Error(
        `Input exceeds maximum size of ${MAX_SKILL_SIZE} bytes. Skill files should be under 1 MB.`
      );
    }
    chunks.push(buf);
  }

  return {
    content: Buffer.concat(chunks).toString("utf-8"),
    sourceUrl: null,
    repoOwner: null,
    repoName: null,
  };
}

// HIGH-1: Validate file path — restrict extensions, resolve symlinks
function readFromFile(path: string): FetchResult {
  const ext = extname(path).toLowerCase();
  if (ext !== ".md" && ext !== ".markdown") {
    throw new Error(
      `Unsupported file extension: ${ext}. Only .md and .markdown files are accepted.`
    );
  }

  // Resolve symlinks to get the real path
  let realPath: string;
  try {
    realPath = realpathSync(resolve(path));
  } catch {
    throw new Error(`File not found or inaccessible: ${path}`);
  }

  const content = readFileSync(realPath, "utf-8");

  // CRITICAL-3: Check file size
  if (Buffer.byteLength(content, "utf-8") > MAX_SKILL_SIZE) {
    throw new Error(
      `File exceeds maximum size of ${MAX_SKILL_SIZE} bytes. Skill files should be under 1 MB.`
    );
  }

  return {
    content,
    sourceUrl: null,
    repoOwner: null,
    repoName: null,
  };
}

// HIGH-5: GitHub fetch with timeout + CRITICAL-2: redirect-safe fetch + HIGH-3: size limit
async function fetchFromGitHub(url: string): Promise<FetchResult> {
  validateUrl(url);

  const parsed = parseGitHubUrl(url);
  if (!parsed) {
    throw new Error(`Could not parse GitHub URL: ${url}`);
  }

  const { owner, repo, branch, path } = parsed;
  const rawUrl = `https://raw.githubusercontent.com/${owner}/${repo}/${branch}/${path}`;

  validateUrl(rawUrl);

  const content = await safeFetch(rawUrl, MAX_SKILL_SIZE, FETCH_TIMEOUT_MS);

  return {
    content,
    sourceUrl: url,
    repoOwner: owner,
    repoName: repo,
  };
}

function parseGitHubUrl(
  url: string
): { owner: string; repo: string; branch: string; path: string } | null {
  const blobMatch = url.match(
    /github\.com\/([^/]+)\/([^/]+)\/blob\/([^/]+)\/(.+)/
  );
  if (blobMatch) {
    return {
      owner: blobMatch[1],
      repo: blobMatch[2],
      branch: blobMatch[3],
      path: blobMatch[4],
    };
  }

  const repoMatch = url.match(/github\.com\/([^/]+)\/([^/]+)\/?$/);
  if (repoMatch) {
    return {
      owner: repoMatch[1],
      repo: repoMatch[2],
      branch: "main",
      path: "SKILL.md",
    };
  }

  return null;
}

// CRITICAL-2: Robust URL validation using URL constructor
function validateUrl(rawUrl: string): void {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid URL: ${rawUrl}`);
  }

  // Must be HTTPS (except for tests)
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error(`Only HTTP(S) URLs are allowed: ${rawUrl}`);
  }

  const hostname = parsed.hostname.toLowerCase();

  // Block private/reserved hostnames
  const blockedHostnames = [
    "localhost",
    "metadata",
    "metadata.google.internal",
    "instance-data",
  ];
  if (blockedHostnames.some((h) => hostname === h || hostname.endsWith(`.${h}`))) {
    throw new Error(`Blocked SSRF attempt (hostname): ${hostname}`);
  }

  // Block private IP ranges — parse the hostname as an IP
  if (isPrivateIp(hostname)) {
    throw new Error(`Blocked SSRF attempt (private IP): ${hostname}`);
  }

  // Block userinfo in URLs (http://user:pass@host)
  if (parsed.username || parsed.password) {
    throw new Error(`URLs with credentials are not allowed: ${rawUrl}`);
  }
}

function isPrivateIp(hostname: string): boolean {
  // Handle IPv6 brackets
  const cleanHost = hostname.replace(/^\[|\]$/g, "");

  // IPv6 loopback
  if (cleanHost === "::1" || cleanHost === "0:0:0:0:0:0:0:1") return true;

  // IPv6-mapped IPv4 (e.g., ::ffff:127.0.0.1)
  const v4MappedMatch = cleanHost.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i);
  if (v4MappedMatch) return isPrivateIpv4(v4MappedMatch[1]);

  // Try to parse as IPv4 (decimal, hex, or octal)
  const ipv4 = parseIpv4(cleanHost);
  if (ipv4 !== null) return isPrivateIpv4Numeric(ipv4);

  return false;
}

function parseIpv4(host: string): number | null {
  // Standard dotted decimal
  const parts = host.split(".");
  if (parts.length === 4 && parts.every((p) => /^\d+$/.test(p))) {
    const nums = parts.map(Number);
    if (nums.every((n) => n >= 0 && n <= 255)) {
      return (nums[0] << 24) | (nums[1] << 16) | (nums[2] << 8) | nums[3];
    }
  }

  // Hex IP (0x7f000001)
  if (/^0x[0-9a-f]+$/i.test(host)) {
    const n = parseInt(host, 16);
    if (n >= 0 && n <= 0xffffffff) return n;
  }

  // Octal IP (0177.0.0.1)
  if (parts.length === 4 && parts.every((p) => /^0[0-7]*$/.test(p))) {
    const nums = parts.map((p) => parseInt(p, 8));
    if (nums.every((n) => n >= 0 && n <= 255)) {
      return (nums[0] << 24) | (nums[1] << 16) | (nums[2] << 8) | nums[3];
    }
  }

  // Decimal integer (2130706433 = 127.0.0.1)
  if (/^\d+$/.test(host)) {
    const n = parseInt(host, 10);
    if (n >= 0 && n <= 0xffffffff) return n;
  }

  return null;
}

function isPrivateIpv4(ip: string): boolean {
  const parts = ip.split(".").map(Number);
  if (parts.length !== 4) return false;
  return isPrivateIpv4Numeric(
    (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]
  );
}

function isPrivateIpv4Numeric(ip: number): boolean {
  const a = (ip >>> 24) & 0xff;
  const b = (ip >>> 16) & 0xff;

  if (a === 127) return true;                    // 127.0.0.0/8
  if (a === 10) return true;                     // 10.0.0.0/8
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 168) return true;       // 192.168.0.0/16
  if (a === 169 && b === 254) return true;       // 169.254.0.0/16 (link-local/metadata)
  if (a === 0) return true;                      // 0.0.0.0/8
  return false;
}

// CRITICAL-2 + HIGH-2: Safe fetch with redirect re-validation, timeout, and size limit
async function safeFetch(
  url: string,
  maxSize: number,
  timeoutMs: number
): Promise<string> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), timeoutMs);

  try {
    let currentUrl = url;

    for (let redirects = 0; redirects <= MAX_REDIRECTS; redirects++) {
      validateUrl(currentUrl);

      const response = await fetch(currentUrl, {
        signal: controller.signal,
        redirect: "manual",
      });

      // Handle redirects with re-validation
      if (
        response.status >= 300 &&
        response.status < 400 &&
        response.headers.get("location")
      ) {
        currentUrl = new URL(
          response.headers.get("location")!,
          currentUrl
        ).toString();
        continue;
      }

      if (!response.ok) {
        throw new Error(
          `Fetch failed: ${response.status} ${response.statusText}`
        );
      }

      // HIGH-3: Check Content-Length header
      const contentLength = response.headers.get("content-length");
      if (contentLength && parseInt(contentLength, 10) > maxSize) {
        throw new Error(
          `Response too large (${contentLength} bytes, max ${maxSize}).`
        );
      }

      // Stream-read with size limit
      const reader = response.body?.getReader();
      if (!reader) {
        throw new Error("No response body");
      }

      const chunks: Uint8Array[] = [];
      let totalSize = 0;

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        totalSize += value.length;
        if (totalSize > maxSize) {
          reader.cancel();
          throw new Error(
            `Response exceeds maximum size of ${maxSize} bytes.`
          );
        }
        chunks.push(value);
      }

      const decoder = new TextDecoder("utf-8");
      return chunks.map((c) => decoder.decode(c, { stream: true })).join("") +
        decoder.decode();
    }

    throw new Error(`Too many redirects (max ${MAX_REDIRECTS}).`);
  } finally {
    clearTimeout(timeout);
  }
}

export async function fetchDeepWikiContext(
  owner: string,
  repo: string
): Promise<string | null> {
  const deepwikiUrl = `https://deepwiki.com/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`;

  try {
    const content = await safeFetch(
      deepwikiUrl,
      MAX_DEEPWIKI_SIZE,
      DEEPWIKI_TIMEOUT_MS
    );

    // Strip HTML tags to extract text
    const text = content
      .replace(/<script[^>]*>[\s\S]*?<\/script>/gi, "")
      .replace(/<style[^>]*>[\s\S]*?<\/style>/gi, "")
      .replace(/<[^>]+>/g, " ")
      .replace(/\s+/g, " ")
      .trim();

    return text.slice(0, 2000) || null;
  } catch {
    return null;
  }
}
