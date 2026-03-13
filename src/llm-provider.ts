import type { AnalysisReport, ParsedSkill } from "./types.js";

// MEDIUM-5: Validate LLM provider URLs against SSRF
function validateProviderUrl(url: string): void {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new Error(`Invalid provider URL: ${url}`);
  }

  const hostname = parsed.hostname.toLowerCase();
  const blocked = ["localhost", "metadata", "metadata.google.internal", "instance-data"];
  if (blocked.some((h) => hostname === h || hostname.endsWith(`.${h}`))) {
    throw new Error(`Provider URL points to blocked hostname: ${hostname}`);
  }

  // Block obvious private IPs
  if (/^(127\.|10\.|0\.|192\.168\.|169\.254\.)/.test(hostname) || hostname === "[::1]") {
    throw new Error(`Provider URL points to private IP: ${hostname}`);
  }
}

// --- Provider interface ---

export interface LLMProvider {
  name: string;
  complete(system: string, user: string, model: string): Promise<string>;
}

// --- Anthropic (direct + custom base URL) ---

export class AnthropicProvider implements LLMProvider {
  name = "anthropic";
  private apiKey: string;
  private baseUrl: string | undefined;

  constructor(apiKey: string, baseUrl?: string) {
    this.apiKey = apiKey;
    this.baseUrl = baseUrl;
  }

  async complete(system: string, user: string, model: string): Promise<string> {
    const Anthropic = (await import("@anthropic-ai/sdk")).default;
    const client = new Anthropic({
      apiKey: this.apiKey,
      ...(this.baseUrl ? { baseURL: this.baseUrl } : {}),
    });

    const response = await client.messages.create({
      model,
      max_tokens: 4096,
      system,
      messages: [{ role: "user", content: user }],
    });

    const textBlock = response.content.find((b) => b.type === "text");
    return textBlock?.text ?? "";
  }
}

// --- AWS Bedrock (via @anthropic-ai/bedrock-sdk) ---

export class BedrockProvider implements LLMProvider {
  name = "bedrock";
  private region: string;

  constructor(region?: string) {
    this.region = region ?? process.env.AWS_REGION ?? "us-east-1";
  }

  async complete(system: string, user: string, model: string): Promise<string> {
    let AnthropicBedrock: any;
    try {
      // @ts-ignore — optional dependency, dynamically imported
      AnthropicBedrock = (await import(/* webpackIgnore: true */ "@anthropic-ai/bedrock-sdk")).default;
    } catch {
      throw new Error(
        "Bedrock provider requires @anthropic-ai/bedrock-sdk. Install it with:\n" +
          "  npm install @anthropic-ai/bedrock-sdk\n" +
          "Then set AWS credentials via environment or AWS profile."
      );
    }

    const client = new AnthropicBedrock({ awsRegion: this.region });

    const response = await client.messages.create({
      model,
      max_tokens: 4096,
      system,
      messages: [{ role: "user", content: user }],
    });

    const textBlock = response.content.find(
      (b: any) => b.type === "text"
    );
    return textBlock?.text ?? "";
  }
}

// --- OpenAI-compatible (Azure OpenAI, OpenAI, any compatible endpoint) ---

export class OpenAICompatibleProvider implements LLMProvider {
  name: string;
  private apiKey: string;
  private baseUrl: string;
  private defaultModel: string;
  private headers: Record<string, string>;

  constructor(options: {
    name?: string;
    apiKey: string;
    baseUrl: string;
    defaultModel?: string;
    headers?: Record<string, string>;
  }) {
    this.name = options.name ?? "openai-compatible";
    this.apiKey = options.apiKey;
    this.baseUrl = options.baseUrl.replace(/\/+$/, "");
    this.defaultModel = options.defaultModel ?? "gpt-4o";
    this.headers = options.headers ?? {};

    // Validate base URL is not pointing at private/internal IPs
    validateProviderUrl(this.baseUrl);
  }

  async complete(system: string, user: string, model: string): Promise<string> {
    const useModel = model === "claude-sonnet-4-20250514" ? this.defaultModel : model;
    const url = `${this.baseUrl}/chat/completions`;

    const response = await fetch(url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${this.apiKey}`,
        ...this.headers,
      },
      body: JSON.stringify({
        model: useModel,
        max_tokens: 4096,
        messages: [
          { role: "system", content: system },
          { role: "user", content: user },
        ],
      }),
    });

    if (!response.ok) {
      const text = await response.text();
      throw new Error(`${this.name} API error (${response.status}): ${text}`);
    }

    const data = (await response.json()) as any;
    return data.choices?.[0]?.message?.content ?? "";
  }
}

// --- Template-based fallback (no LLM needed) ---

export class TemplateProvider implements LLMProvider {
  name = "template";

  async complete(
    _system: string,
    _user: string,
    _model: string
  ): Promise<string> {
    // This is a placeholder — the actual template logic lives in transformer.ts
    // because it needs access to the parsed skill and analysis
    return "";
  }
}

// --- Auto-detection ---

export type ProviderName =
  | "anthropic"
  | "bedrock"
  | "azure"
  | "openai"
  | "custom"
  | "template";

export interface ProviderOptions {
  provider?: ProviderName;
  apiKey?: string;
  baseUrl?: string;
  model?: string;
  awsRegion?: string;
}

export function detectProvider(options: ProviderOptions = {}): {
  provider: LLMProvider;
  model: string;
} {
  const explicit = options.provider;

  // Explicit provider selection
  if (explicit === "anthropic" || (!explicit && process.env.ANTHROPIC_API_KEY)) {
    const key = options.apiKey ?? process.env.ANTHROPIC_API_KEY;
    if (!key) throw new Error("ANTHROPIC_API_KEY is required for Anthropic provider");
    return {
      provider: new AnthropicProvider(
        key,
        options.baseUrl ?? process.env.ANTHROPIC_BASE_URL
      ),
      model: options.model ?? "claude-sonnet-4-20250514",
    };
  }

  if (explicit === "bedrock" || (!explicit && process.env.AWS_ACCESS_KEY_ID)) {
    return {
      provider: new BedrockProvider(options.awsRegion),
      model: options.model ?? "anthropic.claude-sonnet-4-20250514-v1:0",
    };
  }

  if (
    explicit === "azure" ||
    (!explicit && process.env.AZURE_OPENAI_API_KEY && process.env.AZURE_OPENAI_ENDPOINT)
  ) {
    const key = options.apiKey ?? process.env.AZURE_OPENAI_API_KEY;
    const endpoint = options.baseUrl ?? process.env.AZURE_OPENAI_ENDPOINT;
    if (!key || !endpoint) {
      throw new Error(
        "AZURE_OPENAI_API_KEY and AZURE_OPENAI_ENDPOINT are required for Azure provider"
      );
    }
    return {
      provider: new OpenAICompatibleProvider({
        name: "azure-openai",
        apiKey: key,
        baseUrl: endpoint,
        defaultModel: process.env.AZURE_OPENAI_DEPLOYMENT ?? "gpt-4o",
        headers: { "api-key": key },
      }),
      model: options.model ?? process.env.AZURE_OPENAI_DEPLOYMENT ?? "gpt-4o",
    };
  }

  if (explicit === "openai" || (!explicit && process.env.OPENAI_API_KEY)) {
    const key = options.apiKey ?? process.env.OPENAI_API_KEY;
    if (!key) throw new Error("OPENAI_API_KEY is required for OpenAI provider");
    return {
      provider: new OpenAICompatibleProvider({
        name: "openai",
        apiKey: key,
        baseUrl: options.baseUrl ?? "https://api.openai.com/v1",
        defaultModel: "gpt-4o",
      }),
      model: options.model ?? "gpt-4o",
    };
  }

  if (explicit === "custom") {
    const key = options.apiKey ?? process.env.LLM_API_KEY;
    const url = options.baseUrl ?? process.env.LLM_BASE_URL;
    if (!key || !url) {
      throw new Error(
        "LLM_API_KEY and LLM_BASE_URL (or --api-key and --base-url) are required for custom provider"
      );
    }
    return {
      provider: new OpenAICompatibleProvider({
        name: "custom",
        apiKey: key,
        baseUrl: url,
        defaultModel: options.model ?? "default",
      }),
      model: options.model ?? "default",
    };
  }

  if (
    !explicit &&
    process.env.LLM_API_KEY &&
    process.env.LLM_BASE_URL
  ) {
    return {
      provider: new OpenAICompatibleProvider({
        name: "custom",
        apiKey: process.env.LLM_API_KEY,
        baseUrl: process.env.LLM_BASE_URL,
        defaultModel: options.model ?? "default",
      }),
      model: options.model ?? "default",
    };
  }

  // Fallback to template
  return {
    provider: new TemplateProvider(),
    model: "template",
  };
}
