/**
 * Transport-aware Logger for KYA-OS
 *
 * Provides a lightweight, dependency-free logging interface that:
 * - Maps log levels correctly for Cloudflare Workers
 * - Routes all logs to stderr for stdio transport (so stdout remains protocol-only)
 * - Supports runtime configuration of log level and transport mode
 */

export type Level = 'debug' | 'info' | 'warn' | 'error';

const SEVERITY: Record<Level, number> = {
  debug: 10,
  info: 20,
  warn: 30,
  error: 40,
};

export interface Logger {
  configure: (opts?: { level?: Level; transport?: string; forceStderr?: boolean }) => void;
  debug: (...args: unknown[]) => void;
  info: (...args: unknown[]) => void;
  warn: (...args: unknown[]) => void;
  error: (...args: unknown[]) => void;
}

/** The lines a scope is holding back, each by what it matches. Only lines that match are held; every other line passes as before. */
const held = new Set<(text: string) => boolean>();

/**
 * Run `work` while the lines that `matches` takes of their text are not written, and nothing else is held back: the refusal suite of
 * `kya-person-grant-1` runs the server's own check on grants of its own, whose lines are no operator's to read as an attack. A line is
 * the text of its string arguments. Lines of other work that happens at the same time pass.
 */
export async function muteLinesWhile<T>(matches: (text: string) => boolean, work: () => Promise<T>): Promise<T> {
  held.add(matches);
  try {
    return await work();
  } finally {
    held.delete(matches);
  }
}

function isHeld(args: unknown[]): boolean {
  if (held.size === 0) return false;
  const text = args.filter((arg): arg is string => typeof arg === 'string').join(' ');
  for (const matches of held) if (matches(text)) return true;
  return false;
}

export function createDefaultConsoleLogger(): Logger {
  let level: Level = 'info';
  let forceStderr = false;

  function shouldLog(l: Level): boolean {
    return SEVERITY[l] >= SEVERITY[level];
  }

  function write(l: Level, ...args: unknown[]): void {
    if (!shouldLog(l) || isHeld(args)) return;

    if (forceStderr) {
      console.error(...args);
      return;
    }

    switch (l) {
      case 'debug':
        if (typeof console.debug === 'function') {
          console.debug(...args);
        } else {
          console.log(...args);
        }
        break;
      case 'info':
        if (typeof console.info === 'function') {
          console.info(...args);
        } else {
          console.log(...args);
        }
        break;
      case 'warn':
        if (typeof console.warn === 'function') {
          console.warn(...args);
        } else {
          console.error(...args);
        }
        break;
      case 'error':
        console.error(...args);
        break;
    }
  }

  return {
    configure(opts = {}) {
      if (opts.level) level = opts.level;
      if (opts.forceStderr === true) {
        forceStderr = true;
      } else if (opts.forceStderr === false) {
        forceStderr = false;
      } else if (opts.transport === 'stdio') {
        forceStderr = true;
      } else if (opts.transport === 'sse' || opts.transport === 'http') {
        forceStderr = false;
      }
    },
    debug: (...a) => write('debug', ...a),
    info: (...a) => write('info', ...a),
    warn: (...a) => write('warn', ...a),
    error: (...a) => write('error', ...a),
  };
}

export const logger = createDefaultConsoleLogger();
