import { existsSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { Node as SyntaxNode, Parser } from "web-tree-sitter";
import type { ParsedCommand, ShellAnalysis } from "../contracts/types.js";

const MAX_COMMAND_LENGTH = 32_768;
const MAX_DEPTH = 3;
let parserPromise: Promise<Parser> | undefined;

function assetPath(name: string): string {
  const moduleDirectory = path.dirname(fileURLToPath(import.meta.url));
  const candidates = [
    process.env.PLAINGATE_ASSET_DIR ? path.join(process.env.PLAINGATE_ASSET_DIR, name) : "",
    path.resolve(moduleDirectory, "../assets", name),
    path.resolve(moduleDirectory, "../plugin/assets", name),
    path.resolve(process.cwd(), "plugin/assets", name),
    path.resolve(process.cwd(), "node_modules", name === "tree-sitter.wasm" ? "web-tree-sitter" : "tree-sitter-bash", name)
  ].filter(Boolean);
  const found = candidates.find((candidate) => existsSync(candidate));
  if (!found) throw new Error(`ParserAssetMissing:${name}`);
  return found;
}

async function getParser(): Promise<Parser> {
  parserPromise ??= (async () => {
    const { Language, Parser: ParserClass } = await import("web-tree-sitter");
    const runtime = assetPath("tree-sitter.wasm");
    await ParserClass.init({ locateFile: () => runtime });
    const parser = new ParserClass();
    parser.setLanguage(await Language.load(assetPath("tree-sitter-bash.wasm")));
    return parser;
  })();
  return parserPromise;
}

function textOf(source: string, node: SyntaxNode): string {
  return source.slice(node.startIndex, node.endIndex);
}

const DYNAMIC_TYPES = [
  "simple_expansion",
  "expansion",
  "command_substitution",
  "process_substitution",
  "arithmetic_expansion"
];

function decodeLiteral(source: string, node: SyntaxNode): { value: string; dynamic: boolean } {
  const raw = textOf(source, node);
  if (DYNAMIC_TYPES.some((type) => node.descendantsOfType(type).length > 0)) {
    return { value: raw, dynamic: true };
  }
  if (node.type === "command_name" && node.namedChildCount === 1 && node.namedChild(0)) {
    return decodeLiteral(source, node.namedChild(0)!);
  }
  if (node.type === "raw_string" && raw.length >= 2) {
    return { value: raw.slice(1, -1), dynamic: false };
  }
  if (node.type === "string" && raw.length >= 2) {
    return {
      value: raw
        .slice(1, -1)
        .replace(/\\(["\\$`])/g, "$1"),
      dynamic: false
    };
  }
  if (node.type === "word") {
    return { value: raw.replace(/\\(.)/g, "$1"), dynamic: /[*?[]/.test(raw) };
  }
  return { value: raw, dynamic: node.type !== "number" };
}

function commandFromNode(source: string, node: SyntaxNode): ParsedCommand {
  const nameNode = node.childForFieldName("name");
  const argumentNodes = node.childrenForFieldName("argument");
  const decodedName = nameNode ? decodeLiteral(source, nameNode) : { value: "", dynamic: true };
  const decodedArgs = argumentNodes.map((argument) => decodeLiteral(source, argument));
  return {
    name: decodedName.value,
    args: decodedArgs.map((argument) => argument.value),
    source: textOf(source, node),
    dynamic: decodedName.dynamic || decodedArgs.some((argument) => argument.dynamic)
  };
}

function pipelineFromNode(source: string, node: SyntaxNode): string[] {
  return node.namedChildren
    .filter((child) => child.type === "command")
    .map((child) => commandFromNode(source, child).name)
    .filter(Boolean);
}

async function parseBashInternal(command: string, depth: number): Promise<ShellAnalysis> {
  if (command.length > MAX_COMMAND_LENGTH) {
    return {
      commands: [],
      redirects: [],
      pipelines: [],
      coverage: "unknown",
      warnings: ["command-too-large"]
    };
  }
  const parser = await getParser();
  parser.reset();
  const tree = parser.parse(command);
  if (!tree) throw new Error("ShellParseFailed");
  try {
    const root = tree.rootNode;
    const commandNodes = root.descendantsOfType("command");
    const commands = commandNodes.map((node) => commandFromNode(command, node));
    const redirects = root
      .descendantsOfType("file_redirect")
      .map((node) => node.childForFieldName("destination"))
      .filter((node): node is SyntaxNode => Boolean(node))
      .map((node) => decodeLiteral(command, node))
      .map((decoded) => decoded.value);
    const pipelines = root
      .descendantsOfType("pipeline")
      .map((node) => pipelineFromNode(command, node))
      .filter((pipeline) => pipeline.length > 0);
    const warnings: string[] = [];
    let coverage: ShellAnalysis["coverage"] = root.hasError ? "partial" : "recognized";
    if (root.hasError) warnings.push("shell-parse-error");
    if (commands.some((parsed) => parsed.dynamic)) {
      coverage = "partial";
      warnings.push("dynamic-shell-expansion");
    }

    if (depth < MAX_DEPTH) {
      const nestedShells = commands.filter((parsed) => {
        const name = path.basename(parsed.name).toLowerCase();
        const optionIndex = parsed.args.findIndex((argument) => /^-[a-z]*c[a-z]*$/i.test(argument));
        if (optionIndex < 0 || parsed.dynamic) return false;
        if (["sh", "bash", "zsh"].includes(name)) return true;
        // Wrapper prefixes such as `env -i bash -c '...'` hide the interpreter.
        return ["env", "sudo", "doas", "nice", "nohup", "time", "timeout", "watch", "stdbuf", "setsid"].includes(name)
          && parsed.args.slice(0, optionIndex).some((argument) => ["sh", "bash", "zsh"].includes(argument.toLowerCase()));
      });
      for (const nestedShell of nestedShells) {
        const optionIndex = nestedShell.args.findIndex((argument) => /^-[a-z]*c[a-z]*$/i.test(argument));
        const nestedSource = nestedShell.args[optionIndex + 1];
        if (!nestedSource || nestedShell.dynamic) {
          coverage = "partial";
          continue;
        }
        const nested = await parseBashInternal(nestedSource, depth + 1);
        commands.push(...nested.commands);
        redirects.push(...nested.redirects);
        pipelines.push(...nested.pipelines);
        warnings.push(...nested.warnings.map((warning) => `nested:${warning}`));
        if (nested.coverage !== "recognized") coverage = "partial";
      }
    }

    if (commands.length === 0 && command.trim()) {
      coverage = "unknown";
      warnings.push("no-static-command-found");
    }
    return { commands, redirects, pipelines, coverage, warnings: [...new Set(warnings)] };
  } finally {
    tree.delete();
  }
}

export async function parseBash(command: string): Promise<ShellAnalysis> {
  return parseBashInternal(command, 0);
}

function tokenizePowerShell(command: string): { tokens: string[]; dynamic: boolean } {
  const tokens: string[] = [];
  let current = "";
  let quote: "'" | '"' | undefined;
  let escaped = false;
  let dynamic = false;
  for (const character of command) {
    if (escaped) {
      current += character;
      escaped = false;
      continue;
    }
    if (character === "`") {
      escaped = true;
      continue;
    }
    if (quote) {
      if (character === quote) quote = undefined;
      else {
        if (quote === '"' && character === "$") dynamic = true;
        current += character;
      }
      continue;
    }
    if (character === "'" || character === '"') {
      quote = character;
      continue;
    }
    if (/\s/.test(character)) {
      if (current) {
        tokens.push(current);
        current = "";
      }
      continue;
    }
    if ([";", "|", "&"].includes(character)) {
      if (current) {
        tokens.push(current);
        current = "";
      }
      tokens.push(character);
      continue;
    }
    if (character === "$" || character === "(") dynamic = true;
    current += character;
  }
  if (current) tokens.push(current);
  if (quote || escaped) dynamic = true;
  return { tokens, dynamic };
}

export function parsePowerShell(command: string): ShellAnalysis {
  if (command.length > MAX_COMMAND_LENGTH) {
    return { commands: [], redirects: [], pipelines: [], coverage: "unknown", warnings: ["command-too-large"] };
  }
  const { tokens, dynamic } = tokenizePowerShell(command);
  const commands: ParsedCommand[] = [];
  let segment: string[] = [];
  const flush = () => {
    if (segment.length > 0) {
      commands.push({ name: segment[0] ?? "", args: segment.slice(1), source: segment.join(" "), dynamic });
      segment = [];
    }
  };
  for (const token of tokens) {
    if ([";", "|", "&"].includes(token)) flush();
    else segment.push(token);
  }
  flush();
  const known = new Set([
    "get-childitem", "get-content", "select-string", "test-path", "get-location",
    "remove-item", "set-content", "add-content", "new-item", "move-item", "copy-item",
    "invoke-webrequest", "invoke-restmethod", "start-process", "git", "npm", "pnpm", "yarn"
  ]);
  const allKnown = commands.length > 0 && commands.every((parsed) => known.has(parsed.name.toLowerCase()));
  return {
    commands,
    redirects: [],
    pipelines: [],
    coverage: dynamic ? "partial" : allKnown ? "recognized" : "unknown",
    warnings: [
      ...(dynamic ? ["dynamic-powershell-expression"] : []),
      ...(!allKnown ? ["unsupported-powershell-command"] : [])
    ]
  };
}
