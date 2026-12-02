// Minimal Rust delimiter checker for environments without a Rust toolchain.
//
// It balances (), [] and {} outside of string literals, char literals, raw
// strings and comments (including nested block comments). It is not a
// compiler: it catches the editing mistakes that break the bracket
// structure of a file, and nothing else. Type errors, names and lifetimes
// are checked by cargo, not by this script.
//
// Usage:
//   node tools/check_rust_syntax.mjs <file.rs> [<file.rs> ...]
//
// The script exits with a non-zero status on the first file that does not
// parse and names the file and the line of the problem.
import { readFileSync } from 'node:fs';

const pairs = { ')': '(', ']': '[', '}': '{' };

function check(file) {
  const src = readFileSync(file, 'utf8');
  const stack = [];
  let i = 0;
  let line = 1;
  const fail = (msg) => {
    console.error(`${file}:${line}: ${msg}`);
    process.exit(1);
  };
  while (i < src.length) {
    const c = src[i];
    if (c === '\n') { line++; i++; continue; }
    if (c === '/' && src[i + 1] === '/') {
      while (i < src.length && src[i] !== '\n') i++;
      continue;
    }
    if (c === '/' && src[i + 1] === '*') {
      let depth = 1;
      i += 2;
      while (i < src.length && depth > 0) {
        if (src[i] === '\n') line++;
        if (src[i] === '/' && src[i + 1] === '*') { depth++; i += 2; continue; }
        if (src[i] === '*' && src[i + 1] === '/') { depth--; i += 2; continue; }
        i++;
      }
      if (depth > 0) fail('unterminated block comment');
      continue;
    }
    if (c === 'r' && (src[i + 1] === '"' || src[i + 1] === '#')) {
      let j = i + 1;
      let hashes = 0;
      while (src[j] === '#') { hashes++; j++; }
      if (src[j] === '"') {
        const end = '"' + '#'.repeat(hashes);
        i = j + 1;
        const at = src.indexOf(end, i);
        if (at === -1) fail('unterminated raw string');
        line += src.slice(i, at).split('\n').length - 1;
        i = at + end.length;
        continue;
      }
    }
    if (c === '"') {
      i++;
      while (i < src.length && src[i] !== '"') {
        if (src[i] === '\n') fail('newline in string literal');
        if (src[i] === '\\') i++;
        i++;
      }
      if (i >= src.length) fail('unterminated string literal');
      i++;
      continue;
    }
    if (c === "'") {
      if (src[i + 1] === '\\') {
        let j = i + 2;
        while (j < src.length && src[j] !== "'") j++;
        if (j >= src.length) fail('unterminated char literal');
        i = j + 1;
        continue;
      }
      if (src[i + 1] !== undefined && src[i + 2] === "'") { i += 3; continue; }
      // Otherwise a lifetime: skip the quote.
      i++;
      continue;
    }
    if (c === '(' || c === '[' || c === '{') { stack.push({ c, line }); i++; continue; }
    if (c === ')' || c === ']' || c === '}') {
      const top = stack.pop();
      if (!top || top.c !== pairs[c]) fail(`unbalanced '${c}'`);
      i++;
      continue;
    }
    i++;
  }
  if (stack.length > 0) {
    fail(`unclosed '${stack[stack.length - 1].c}' opened at line ${stack[stack.length - 1].line}`);
  }
  console.log(`PARSES ${file}`);
}

const files = process.argv.slice(2);
if (files.length === 0) {
  console.error('usage: node tools/check_rust_syntax.mjs <file.rs> [<file.rs> ...]');
  process.exit(2);
}
for (const file of files) check(file);
