import { describe, expect, it } from 'vitest';
import * as worker from '../src/index';

// The Workers runtime treats every named export of the entry module as an entrypoint and refuses
// to start a module whose named export is not a function (wrangler dev: "Incorrect type for map
// entry ...: the provided value is not of type 'function or ExportedHandler'"). Only `default` may
// be a non-function.
describe('worker entry module', () => {
  it('exports only functions besides the default handler', () => {
    const notFunctions = Object.entries(worker)
      .filter(([name, value]) => name !== 'default' && typeof value !== 'function')
      .map(([name]) => name);
    expect(notFunctions).toEqual([]);
  });
});
