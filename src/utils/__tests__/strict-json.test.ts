import { describe, expect, it } from 'vitest';
import { parseStrictJson, parseStrictJsonAt } from '../strict-json.js';

describe('JSON in which each object names a member once', () => {
  it.each([
    '{}',
    '[]',
    '"a"',
    '7',
    'null',
    '{"a":1,"b":{"a":2,"b":[{"a":3},{"a":4}]}}',
    '[{"a":1},{"a":1}]',
    '{"a":"a","b":"a"}',
    '{"a":"{\\"a\\":1,","b":"[\\"a\\"]"}',
    '{"a\\"b":1,"a":2,"b":3}',
    '{"a\\\\":1,"a":2}',
    ' { "a" : [ 1 , { "a" : 2 } ] , "b" : { } } ',
  ])('reads as JSON.parse reads it: %s', (text) => {
    expect(parseStrictJson(text)).toEqual(JSON.parse(text));
  });

  it.each<[string, string, string]>([
    ['in the outermost object', '{"a":1,"a":2}', 'a'],
    ['with the same value each time', '{"a":1,"b":2,"a":1}', 'a'],
    ['in a nested object', '{"tctx":{"purpose":"read","purpose":"write"}}', 'purpose'],
    ['in an object inside a list', '{"scope":[1,{"x":1,"x":2}]}', 'x'],
    ['once written with an escape', '{"a":1,"\\u0061":2}', 'a'],
    ['holding an escaped quote', '{"a\\"b":1,"a\\"b":2}', 'a"b'],
    ['empty', '{"":1,"":2}', ''],
    ['after a list that closed', '{"a":[{"b":1}],"a":2}', 'a'],
  ])('is not JSON that names a member twice %s', (_where, text, name) => {
    expect(() => parseStrictJson(text)).toThrow(new SyntaxError(`JSON names the member ${JSON.stringify(name)} twice in one object`));
  });

  it('is not text that is no JSON at all', () => {
    expect(() => parseStrictJson('{"a":1')).toThrow(SyntaxError);
    expect(() => parseStrictJson('')).toThrow(SyntaxError);
  });

  it('says nothing of text it cannot read, which is its sender, and quotes no character of it', () => {
    for (const text of ['{"a":@1}', '{"a":1}@x', '@'.repeat(100)]) {
      expect(() => parseStrictJson(text.replaceAll('@', '\u202e'))).toThrow(new SyntaxError('The text is not JSON'));
    }
  });

  it('quotes a name given twice as one printed line, cut after 64 characters', () => {
    expect(() => parseStrictJson('{"a\u202eb":1,"a\u202eb":2}')).toThrow(new SyntaxError('JSON names the member "a\uFFFDb" twice in one object'));
    const long = 'x'.repeat(100);
    expect(() => parseStrictJson(`{"${long}":1,"${long}":2}`)).toThrow(new SyntaxError(`JSON names the member "${'x'.repeat(64)}\u2026" twice in one object`));
  });

  it('finds a name given twice however deep it lies', () => {
    const depth = 20_000;
    const nested = `${'{"a":'.repeat(depth)}{"b":1,"b":2}${'}'.repeat(depth)}`;
    expect(() => parseStrictJson(nested)).toThrow(new SyntaxError('JSON names the member "b" twice in one object'));
    const lists = `${'['.repeat(depth)}{"b":1,"c":2}${']'.repeat(depth)}`;
    expect(() => parseStrictJson(lists)).not.toThrow();
  });
});

describe('the names of an object, in the order the text gives them', () => {
  it('are those of the object at the path, as the text writes them, a name that is an array index among them', () => {
    const text = '{"sets":{"b":"1","20":"2","a":"3","3":"4"},"moreAvailable":true}';
    expect(Object.keys((JSON.parse(text) as { sets: object }).sets)).toEqual(['3', '20', 'b', 'a']);
    expect(parseStrictJsonAt(text, ['sets'])).toEqual({ value: JSON.parse(text), names: ['b', '20', 'a', '3'] });
  });

  it('are the names of the outermost object for a path of no names', () => {
    expect(parseStrictJsonAt('{"2":1,"1":2}', []).names).toEqual(['2', '1']);
    expect(parseStrictJsonAt('[{"2":1,"1":2}]', []).names).toBeUndefined();
  });

  it('read a name written with escapes as the name it is', () => {
    expect(parseStrictJsonAt('{"s\\u0065ts":{"\\u0031":"x","b":"y"}}', ['sets']).names).toEqual(['1', 'b']);
  });

  it('are of the object under each name of the path in turn, and of no object with those names anywhere else', () => {
    const text = '{"x":{"sets":{"a":1}},"sets":{"c":{"sets":{"d":1}},"b":[{"e":1}]},"y":[{"sets":{"f":1}}]}';
    expect(parseStrictJsonAt(text, ['sets']).names).toEqual(['c', 'b']);
    expect(parseStrictJsonAt(text, ['sets', 'c']).names).toEqual(['sets']);
    expect(parseStrictJsonAt(text, ['sets', 'c', 'sets']).names).toEqual(['d']);
    expect(parseStrictJsonAt(text, ['sets', 'b']).names).toBeUndefined();
  });

  it.each(['[{"sets":{"a":1}}]', '{"sets":[{"a":1}]}', '{"sets":"{\\"a\\":1}"}', '{"sets":null}', '{"other":{"a":1}}'])(
    'are none where no object is at the path: %s',
    (text) => {
      expect(parseStrictJsonAt(text, ['sets'])).toEqual({ value: JSON.parse(text), names: undefined });
    },
  );

  it('are none for an object that names nothing', () => {
    expect(parseStrictJsonAt('{"sets":{}}', ['sets']).names).toEqual([]);
  });

  it('keep a name `__proto__` as the text gives it, and the value holds it as its own', () => {
    const { value, names } = parseStrictJsonAt('{"sets":{"__proto__":"t","a":"u"}}', ['sets']);
    expect(names).toEqual(['__proto__', 'a']);
    expect(Object.getOwnPropertyDescriptor((value as { sets: object }).sets, '__proto__')?.value).toBe('t');
  });

  it('are read strictly: a name given twice anywhere is refused', () => {
    expect(() => parseStrictJsonAt('{"sets":{"a":1,"a":2}}', ['sets'])).toThrow(/twice/);
    expect(() => parseStrictJsonAt('{"x":{"a":1,"a":2},"sets":{}}', ['sets'])).toThrow(/twice/);
    expect(() => parseStrictJsonAt('{"sets":{}', ['sets'])).toThrow(new SyntaxError('The text is not JSON'));
  });
});
