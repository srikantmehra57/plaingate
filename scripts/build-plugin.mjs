import { cp, mkdir, rm, chmod } from "node:fs/promises";
import path from "node:path";
import { build } from "esbuild";

const root = process.cwd();
const rootDist = path.join(root, "dist");
const pluginDist = path.join(root, "plugin", "dist");
const pluginAssets = path.join(root, "plugin", "assets");

await rm(rootDist, { recursive: true, force: true });
await rm(pluginDist, { recursive: true, force: true });
await mkdir(rootDist, { recursive: true });
await mkdir(pluginDist, { recursive: true });
await mkdir(pluginAssets, { recursive: true });

const common = {
  bundle: true,
  platform: "node",
  format: "esm",
  target: "node20",
  legalComments: "none",
  sourcemap: false,
  minify: false
};

await Promise.all([
  build({ ...common, entryPoints: [path.join(root, "src/hook.ts")], outfile: path.join(pluginDist, "plaingate-hook.mjs") }),
  build({ ...common, entryPoints: [path.join(root, "src/cli.ts")], outfile: path.join(rootDist, "cli.mjs") }),
  build({ ...common, entryPoints: [path.join(root, "src/cli.ts")], outfile: path.join(pluginDist, "plaingate-cli.mjs") })
]);

await Promise.all([
  cp(path.join(root, "node_modules/web-tree-sitter/web-tree-sitter.wasm"), path.join(pluginAssets, "tree-sitter.wasm")),
  cp(path.join(root, "node_modules/tree-sitter-bash/tree-sitter-bash.wasm"), path.join(pluginAssets, "tree-sitter-bash.wasm"))
]);
await chmod(path.join(rootDist, "cli.mjs"), 0o755);
await chmod(path.join(pluginDist, "plaingate-cli.mjs"), 0o755);
await chmod(path.join(pluginDist, "plaingate-hook.mjs"), 0o644);
await chmod(path.join(pluginAssets, "tree-sitter.wasm"), 0o644);
await chmod(path.join(pluginAssets, "tree-sitter-bash.wasm"), 0o644);

process.stdout.write("Built PlainGate CLI and self-contained Claude plugin.\n");
