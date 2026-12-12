// Minimal typings for the Node built-in used by src/stdio.ts (the Worker build has no Node types).
declare module 'node:readline' {
  export function createInterface(opts: { input: unknown; crlfDelay?: number }): {
    on(event: 'line', cb: (line: string) => void): void;
  };
}
