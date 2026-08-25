export const ROUTINE_COMMANDS = new Set([
  "echo", "printf", "pwd", "ls", "cat", "head", "tail", "less", "more", "grep", "rg",
  "wc", "sort", "uniq", "which", "whereis", "type", "true", "false", "test", "sleep",
  "date", "whoami", "uname", "printenv", "get-childitem", "get-content", "select-string",
  "test-path", "get-location", "du", "df", "stat", "file", "realpath", "dirname", "basename",
  "cut", "tr", "diff", "cmp", "jq", "sed", "awk", "man"
]);

export const READ_COMMANDS = new Set(["cat", "head", "tail", "less", "more", "zcat", "bat", "get-content"]);

/** Tools that dump file/binary contents and may expose secrets when aimed at credential paths. */
export const DUMP_COMMANDS = new Set(["strings", "xxd", "hexdump", "od", "base64"]);

export const INTERPRETERS = new Set([
  "sh", "bash", "zsh", "dash", "ksh", "pwsh", "powershell",
  "python", "python3", "node", "deno", "bun", "ruby", "perl", "osascript"
]);

export const DOWNLOAD_TOOLS = new Set(["curl", "wget", "invoke-webrequest", "invoke-restmethod"]);

export const META_FLAGS = new Set(["--version", "-v", "-V", "--help", "version", "help"]);

export const DOCKER_INSPECT_OPS = new Set([
  "ps", "images", "logs", "version", "info", "inspect", "top", "stats", "config", "context", "port", "events"
]);
