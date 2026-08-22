import { analyzeAction } from "./analyze.js";
import { normalizeClaudeEvent, parseClaudeEvent } from "./adapters/claude/normalize.js";
import { fallbackHookOutput } from "./fallback.js";
import { renderClaudeHookOutput } from "./render/text.js";

const MAX_STDIN_BYTES = 2 * 1024 * 1024;

async function readStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of process.stdin) {
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buffer.length;
    if (total > MAX_STDIN_BYTES) throw new Error("HookInputTooLarge");
    chunks.push(buffer);
  }
  return Buffer.concat(chunks).toString("utf8");
}

export async function hookMain(): Promise<void> {
  try {
    const raw = await readStdin();
    const event = parseClaudeEvent(JSON.parse(raw));
    const result = await analyzeAction(normalizeClaudeEvent(event));
    const output = renderClaudeHookOutput(result.policy.behavior, result.explanation);
    if (output) process.stdout.write(JSON.stringify(output));
  } catch (error) {
    process.stdout.write(JSON.stringify(fallbackHookOutput(error)));
  }
}

await hookMain();
