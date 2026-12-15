'use strict';

const MAX_TEXT = 2 * 1024 * 1024;
const MAX_LINES = 50000;
const MAX_DEPTH = 64;

class YamlError extends Error {
  constructor(line, message) {
    super(message);
    this.line = line;
  }
}

function fail(line, message) {
  throw new YamlError(line, message);
}

function checkDepth(depth, line) {
  if (depth > MAX_DEPTH) fail(line, 'YAML nesting limit exceeded.');
}

function node(type, value, line, end = line, form = 'block', indent = 0) {
  return { type, value, line, end, form, indent };
}

const get = (obj, key) => obj?.type === 'map' ? obj.value[key]?.node : undefined;
const keyLine = (obj, key) => obj?.type === 'map' ? obj.value[key]?.line ?? obj.line : obj?.line;
const items = (obj) => obj?.type === 'seq' ? obj.value : [];
const scalar = (obj) => obj?.type === 'scalar' ? obj.value : undefined;

function set(map, key, value, line) {
  if (typeof key !== 'string' || key === '<<') fail(line, 'Unsupported YAML mapping key.');
  if (Object.hasOwn(map, key)) fail(line, 'Duplicate YAML mapping key.');
  map[key] = { node: value, line };
}

// A quote opens a token, and a comment begins at a separation character.
function outsideQuotes(text, visit) {
  let quote = '';
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quote) {
      if ((quote === '"' && c === '\\') || (quote === "'" && c === "'" && text[i + 1] === "'")) i++;
      else if (c === quote) quote = '';
      continue;
    }
    if ((c === '"' || c === "'") && (i === 0 || /[\s[{:,\-]/.test(text[i - 1]))) quote = c;
    else if (visit(c, i)) return i;
  }
  return -1;
}

function splitComment(text) {
  const at = outsideQuotes(text, (c, i) => c === '#' && (i === 0 || /\s/.test(text[i - 1])));
  return at < 0 ? [text.trimEnd(), ''] : [text.slice(0, at).trimEnd(), text.slice(at + 1).trim()];
}

function mappingColon(text) {
  let flowDepth = 0;
  return outsideQuotes(text, (c, i) => {
    if (c === '[' || c === '{') flowDepth++;
    if (c === ']' || c === '}') flowDepth--;
    return !flowDepth && c === ':' && (i + 1 === text.length || /\s/.test(text[i + 1]));
  });
}

const sequenceItem = (text) => /^-(?:[ \t]|$)/.test(text);
const plainKey = (text, line) => {
  if (!text || /^[[\]{}?,!&*|>@%]|^[?:-](?:\s|$)/.test(text)) fail(line, 'Unsupported YAML mapping key.');
  return text;
};

function plain(text, line) {
  if (/^[[\]{}?,!&*|>@%]|^[?:-](?:\s|$)/.test(text) || mappingColon(text) !== -1) {
    fail(line, 'Invalid or unsupported YAML scalar.');
  }
  if (/^(?:null|~)$/i.test(text)) return null;
  if (/^(?:true|false)$/i.test(text)) return text.toLowerCase() === 'true';
  if (/^[+-]?(?:0x[\da-f]+|0o[0-7]+)$/i.test(text)) {
    return (text[0] === '-' ? -1 : 1) * Number(text.replace(/^[+-]/, ''));
  }
  if (/^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:e[+-]?\d+)?$/i.test(text)) return Number(text);
  return text;
}

const escapes = Object.freeze({
  '0': '\0', a: '\x07', b: '\b', t: '\t', n: '\n', v: '\v', f: '\f', r: '\r',
  e: '\x1b', ' ': ' ', '"': '"', '/': '/', '\\': '\\', N: '\x85', _: '\xa0',
  L: '\u2028', P: '\u2029',
});
const widths = { x: 2, u: 4, U: 8 };

class Inline {
  constructor(text, line) {
    this.text = text;
    this.line = line;
    this.pos = 0;
  }

  peek() { return this.text[this.pos]; }

  take() {
    const char = this.text[this.pos++];
    if (char === '\n') this.line++;
    return char;
  }

  skip() {
    while (/\s/.test(this.peek() ?? 'x')) this.take();
  }

  expect(expected) {
    if (this.peek() !== expected) fail(this.line, 'Malformed YAML flow collection.');
    this.take();
  }

  quoted() {
    const quote = this.take();
    let result = '';
    while (this.pos < this.text.length) {
      const char = this.take();
      if (char === quote) {
        if (quote !== "'" || this.peek() !== "'") return result;
        result += this.take();
      } else if (quote === '"' && char === '\\') {
        const esc = this.take();
        if (esc === '\n') {
          while (/[ \t]/.test(this.peek() ?? 'x')) this.take();
        } else if (Object.hasOwn(escapes, esc)) result += escapes[esc];
        else if (Object.hasOwn(widths, esc)) {
          const width = widths[esc];
          const hex = this.text.slice(this.pos, this.pos + width);
          const point = Number.parseInt(hex, 16);
          if (hex.length !== width || !/^[\da-f]+$/i.test(hex) || point > 0x10ffff ||
            (point >= 0xd800 && point <= 0xdfff)) fail(this.line, 'Invalid YAML Unicode escape.');
          this.pos += width;
          result += String.fromCodePoint(point);
        } else fail(this.line, 'Invalid YAML string escape.');
      } else if (char === '\n') {
        let breaks = 1;
        while (/[ \t\n]/.test(this.peek() ?? 'x')) if (this.take() === '\n') breaks++;
        result = result.trimEnd() + (breaks === 1 ? ' ' : '\n'.repeat(breaks - 1));
      } else result += char;
    }
    fail(this.line, 'Unterminated YAML quoted scalar.');
  }

  token(isKey) {
    const start = this.pos;
    const line = this.line;
    while (this.pos < this.text.length) {
      const c = this.peek();
      const next = this.text[this.pos + 1] ?? ' ';
      if (/[[\]{},]/.test(c) || (c === ':' && (isKey || /[\s[\]{},]/.test(next)))) break;
      this.take();
    }
    const text = this.text.slice(start, this.pos).trim().replace(/[ \t]*\n[ \t]*/g, ' ');
    if (!text) fail(line, 'Missing YAML flow value.');
    return isKey ? plainKey(text, line) : plain(text, line);
  }

  value(depth) {
    const line = this.line;
    checkDepth(depth, line);
    const start = this.peek();
    if (start === "'" || start === '"') return node('scalar', this.quoted(), line, this.line, 'quoted');
    if (start !== '[' && start !== '{') return node('scalar', this.token(false), line, this.line, 'flow');
    const isMap = this.take() === '{';
    const end = isMap ? '}' : ']';
    const value = isMap ? Object.create(null) : [];
    this.skip();
    while (this.pos < this.text.length && this.peek() !== end) {
      if (isMap) {
        const keyLine = this.line;
        const key = /['"]/.test(this.peek()) ? this.quoted() : this.token(true);
        this.skip();
        this.expect(':');
        this.skip();
        const child = this.peek() === ',' || this.peek() === '}' ? node('scalar', null, this.line) : this.value(depth + 1);
        set(value, key, child, keyLine);
      } else value.push(this.value(depth + 1));
      this.skip();
      if (this.peek() !== ',') break;
      this.take();
      this.skip();
    }
    this.expect(end);
    return node(isMap ? 'map' : 'seq', value, line, this.line, 'flow');
  }
}

class Block {
  constructor(rows) {
    this.rows = rows;
    this.pos = 0;
  }

  peek() {
    while (this.pos < this.rows.length && !this.rows[this.pos].text) this.pos++;
    return this.rows[this.pos];
  }

  check(row) {
    if (row.tab) fail(row.line, 'Tabs cannot indent a YAML node.');
  }

  read(indent, depth) {
    const row = this.peek();
    this.check(row);
    checkDepth(depth, row.line);
    if (sequenceItem(row.text)) return this.sequence(indent, depth);
    if (mappingColon(row.text) >= 0) return this.map(indent, depth);
    this.pos++;
    return this.value(row.text, row, indent, depth);
  }

  sequence(indent, depth) {
    const start = this.peek().line;
    const values = [];
    let row;
    while ((row = this.peek()) && row.indent === indent && sequenceItem(row.text)) {
      this.check(row);
      this.pos++;
      const end = row.text.slice(1);
      const text = end.trimStart();
      const itemIndent = indent + 1 + end.length - text.length;
      const item = { ...row, text, indent: itemIndent };
      if (text && sequenceItem(text)) {
        this.pos--;
        this.rows[this.pos] = item;
        values.push(this.read(itemIndent, depth + 1));
      } else if (text && mappingColon(text) >= 0) {
        values.push(this.map(itemIndent, depth + 1, item));
      } else values.push(this.value(text, row, indent, depth + 1));
    }
    return node('seq', values, start, values.at(-1).end, 'block', indent);
  }

  map(indent, depth, first) {
    const start = (first || this.peek()).line;
    checkDepth(depth, start);
    const value = Object.create(null);
    let end = start;
    let row = first;
    for (;;) {
      if (!row) {
        row = this.peek();
        if (!row || row.indent < indent || (row.indent === indent && sequenceItem(row.text))) break;
        if (row.indent !== indent) fail(row.line, 'Unexpected YAML indentation.');
        this.check(row);
        this.pos++;
      }
      const colon = mappingColon(row.text);
      if (colon < 0) fail(row.line, 'Expected a YAML mapping key and colon.');
      const keyText = row.text.slice(0, colon).trim();
      let key;
      if (/^['"]/.test(keyText)) {
        const parser = new Inline(keyText, row.line);
        key = parser.quoted();
        if (parser.pos !== keyText.length) fail(row.line, 'Invalid quoted YAML mapping key.');
      } else key = plainKey(keyText, row.line);
      const parsed = this.value(row.text.slice(colon + 1).trimStart(), row, indent, depth + 1, true);
      set(value, key, parsed, row.line);
      end = parsed.end;
      row = undefined;
    }
    return node('map', value, start, end, 'block', indent);
  }

  value(text, row, indent, depth, allowIndentlessSequence = false) {
    checkDepth(depth, row.line);
    if (!text) {
      const next = this.peek();
      if (next && (next.indent > indent || (allowIndentlessSequence && next.indent === indent && sequenceItem(next.text)))) {
        return this.read(next.indent, depth);
      }
      return node('scalar', null, row.line);
    }
    if (/^[|>]/.test(text)) return this.blockScalar(text, row, indent);
    if (!/^[[{'"]/.test(text)) return node('scalar', plain(text, row.line), row.line);

    // Gather flow/quoted continuations only until the enclosing expression closes.
    // Comments are recognized outside quotes even when a quote starts on a prior row.
    let quote = '';
    const stack = [];
    const chunks = [];
    let continued = false;
    for (;;) {
      let end = text.length;
      for (let i = 0; i < text.length; i++) {
        const c = text[i];
        if (quote) {
          if ((quote === '"' && c === '\\') || (quote === "'" && c === "'" && text[i + 1] === "'")) i++;
          else if (c === quote) quote = '';
        } else if (c === '#' && (i === 0 || /\s/.test(text[i - 1]))) {
          if (continued) this.rows[this.pos - 1].comment = text.slice(i + 1).trim();
          end = i;
          break;
        } else if (/['"]/.test(c) && (i === 0 || /[\s[{:,]/.test(text[i - 1]))) quote = c;
        else if (c === '[' || c === '{') {
          stack.push(c);
          checkDepth(depth + stack.length, continued ? this.rows[this.pos - 1].line : row.line);
        } else if (c === ']' || c === '}') {
          if (stack.pop() !== (c === ']' ? '[' : '{')) {
            fail(continued ? this.rows[this.pos - 1].line : row.line, 'Mismatched YAML flow delimiter.');
          }
        }
      }
      chunks.push(text.slice(0, end));
      if (!quote && !stack.length) break;
      const next = this.rows[this.pos];
      if (!next) fail(this.rows.at(-1)?.line ?? row.line, 'Unterminated YAML flow collection or quoted scalar.');
      if (next.text && next.indent <= indent && !/^[\]}]/.test(next.text)) {
        fail(next.line, 'Unterminated or misindented YAML flow collection or quoted scalar.');
      }
      this.pos++;
      continued = true;
      next.comment = '';
      text = next.raw.trimStart();
    }
    const parser = new Inline(chunks.join('\n'), row.line);
    const result = parser.value(depth);
    parser.skip();
    if (parser.pos < parser.text.length) fail(parser.line, 'Unexpected text after YAML value.');
    return result;
  }

  blockScalar(header, row, indent) {
    const match = /^([|>])([1-9]?[+-]?|[+-]?[1-9]?)$/.exec(header);
    if (!match) fail(row.line, 'Invalid YAML block scalar header.');
    const width = Number(match[2].match(/\d/)?.[0]);
    let margin = width ? indent + width : undefined;
    const lines = [];
    let end = row.line;
    let breaks = 0;
    while (this.pos < this.rows.length) {
      const next = this.rows[this.pos];
      if (next.raw.trim()) {
        if (next.indent <= indent) break;
        margin ??= next.indent;
        if (next.indent < margin) {
          if (next.comment && !next.text) break;
          fail(next.line, 'Invalid YAML block scalar indentation.');
        }
      }
      next.comment = '';
      lines.push(next.raw.length > (margin ?? Infinity) ? next.raw.slice(margin) : '');
      end = next.line;
      breaks = next.eol ? 1 : 0;
      this.pos++;
    }
    let value = '';
    const lastContent = lines.findLastIndex((line) => line !== '');
    for (let i = 0; i < lines.length; i++) {
      const curr = lines[i];
      const next = lines[i + 1];
      value += curr;
      if (next === undefined) value += '\n'.repeat(breaks);
      else if (match[1] === '|' || !curr || /^[ \t]/.test(curr) || /^[ \t]/.test(next)) value += '\n';
      else if (next) value += ' ';
      else if (i === lastContent) {
        value += '\n'.repeat(lines.length - i - 1 + breaks);
        break;
      }
    }
    if (!match[2].includes('+')) {
      const terminated = value.endsWith('\n');
      value = value.replace(/\n+$/, '');
      if (terminated && lastContent >= 0 && !match[2].includes('-')) value += '\n';
    }
    return node('scalar', value, row.line, end, 'literal', indent);
  }
}

function makeRow(raw, i, eol) {
  const indent = raw.match(/^ */)[0].length;
  const tab = raw[indent] === '\t';
  const [text, comment] = splitComment(raw.slice(indent).trimStart());
  return { raw, line: i + 1, indent, text, comment, tab, eol };
}

function parseYaml(text) {
  const documents = [];
  const errors = [];
  const comments = [];
  if (typeof text !== 'string' || text.length > MAX_TEXT) {
    return { documents, comments, errors: [{ line: 1, message: 'Invalid input or YAML size limit exceeded.' }] };
  }
  const rawLines = text.replace(/^\uFEFF/, '').split(/\r\n|\n|\r/);
  const finalBreak = rawLines.at(-1) === '';
  if (finalBreak) rawLines.pop();
  if (rawLines.length > MAX_LINES) {
    return { documents, comments, errors: [{ line: MAX_LINES + 1, message: 'YAML line limit exceeded.' }] };
  }

  let rows = [];
  let ended = false;
  let started = false;
  let document = 1;
  function flush() {
    const parser = new Block(rows);
    try {
      const first = parser.peek();
      if (first) {
        const root = parser.read(first.indent, 0);
        const extra = parser.peek();
        if (extra) fail(extra.line, 'Expected a YAML document separator or coherent indentation.');
        documents.push({ ...root, document });
      }
    } catch (error) {
      if (!(error instanceof YamlError)) throw error;
      errors.push({ line: error.line, message: error.message, document });
    }
    for (const row of rows) if (row.comment) comments.push({ line: row.line, text: row.comment });
    rows = [];
  }

  for (let i = 0; i < rawLines.length; i++) {
    const raw = rawLines[i];
    const control = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(raw);
    if (control) {
      errors.push({ line: i + 1, message: 'Disallowed YAML control character.', document });
      continue;
    }
    const separator = /^(---|\.\.\.)(?=[ \t]|$)/.exec(raw);
    if (separator) {
      flush();
      const rest = raw.slice(3).trimStart();
      const row = makeRow(rest, i, i < rawLines.length - 1 || finalBreak);
      ended = separator[1] === '...';
      if (!ended && started) document++;
      started = true;
      if (ended && row.text) errors.push({ line: i + 1, message: 'Unexpected content after YAML document end marker.', document });
      else if (ended && row.comment) comments.push({ line: row.line, text: row.comment });
      else if (!ended && rest) rows.push(row);
      continue;
    }
    const row = makeRow(raw, i, i < rawLines.length - 1 || finalBreak);
    if (ended && row.text) {
      document++;
      errors.push({ line: i + 1, message: 'Expected a YAML document start marker.', document });
      ended = false;
    }
    if (row.text) started = true;
    rows.push(row);
  }
  flush();
  return { documents, errors, comments };
}

module.exports = { parseYaml, get, items, scalar, keyLine };
