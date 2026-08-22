import { analyzeAction } from "./analyze.js";
import { normalizeClaudeEvent, parseClaudeEvent } from "./adapters/claude/normalize.js";
import { fallbackHookOutput } from "./fallback.js";
import { renderClaudeHookOutput } from "./render/text.js";

const MAX_STDIN_BYTES = 2 * 1024 * 1024;
const STDIN_DEADLINE_MS = 2_500;

async function readStdin(): Promise<string> {
  return new Promise<string>((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let settled = false;
    const finish = (run: () => void) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      run();
    };
    const timer = setTimeout(() => {
      finish(() => {
        process.stdin.destroy();
        reject(new Error("HookStdinTimeout"));
      });
    }, STDIN_DEADLINE_MS);
    timer.unref?.();
    process.stdin.on("data", (chunk: Buffer | string) => {
      if (settled) return;
      const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      total += buffer.length;
      if (total > MAX_STDIN_BYTES) {
        finish(() => {
          process.stdin.destroy();
          reject(new Error("HookInputTooLarge"));
        });
        return;
      }
      chunks.push(buffer);
    });
    process.stdin.on("end", () => {
      finish(() => resolve(Buffer.concat(chunks).toString("utf8")));
    });
    process.stdin.on("error", (error: Error) => {
      finish(() => reject(error));
    });
  });
}

function writeOutput(payload: Record<string, unknown>): void {
  process.stdout.write(JSON.stringify(payload));
}

export async function hookMain(): Promise<void> {
  try {
    const raw = await readStdin();
    const event = parseClaudeEvent(JSON.parse(raw));
    const result = await analyzeAction(normalizeClaudeEvent(event));
    const output = renderClaudeHookOutput(result.policy.behavior, result.explanation);
    if (output) writeOutput(output);
  } catch (error) {
    writeOutput(fallbackHookOutput(error));
  }
}

process.stdout.on("error", () => {
  // A closed or broken pipe must not crash the hook or change its exit code.
});

await hookMain();
