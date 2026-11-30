'use strict';

const STRUCTURE = 'structure';
const EXECUTABLE = 'executable';
const WORD = 'word';
const ARGUMENT = 'argument';
const OPTION = 'option';

const RANK = Object.freeze({
  [ARGUMENT]: 1,
  [WORD]: 2,
  [EXECUTABLE]: 3,
  [OPTION]: 4,
  [STRUCTURE]: 5,
});

const ACTIVE_UNQUOTED = new Set(';&|<>()$`\\"\'\n\r');
const ACTIVE_IN_DOUBLE = new Set('"$`\\');
const COMMAND_BREAKS = [';', '&', '|', '\n', '(', '`'];

function rank(verdict) {
  return (verdict && RANK[verdict]) || 0;
}

function hasMeta(value) {
  if (!value) return false;
  for (const ch of value) {
    if (ACTIVE_UNQUOTED.has(ch)) return true;
  }
  return false;
}

function isSpace(ch) {
  return ch !== undefined && /\s/.test(ch);
}

function isAlnum(ch) {
  return ch !== undefined && /[\p{L}\p{N}]/u.test(ch);
}

function quoteState(command, pos) {
  let state = null;
  let i = 0;
  while (i < pos) {
    const c = command[i];
    if (state === null) {
      if (c === '\\') {
        i += 2;
        continue;
      }
      if (c === "'" || c === '"') {
        state = c;
      }
    } else if (state === "'") {
      if (c === "'") state = null;
    } else {
      if (c === '\\') {
        i += 2;
        continue;
      }
      if (c === '"') state = null;
    }
    i += 1;
  }
  return state;
}

function isBroken(command) {
  return quoteState(command, command.length) !== null;
}

function afterEndOfOptions(command, start) {
  let begin = 0;
  for (const ch of COMMAND_BREAKS) {
    const idx = command.lastIndexOf(ch, start - 1);
    if (idx + 1 > begin) begin = idx + 1;
  }
  let i = command.indexOf('--', begin);
  while (i !== -1 && i < start) {
    const alone =
      (i === begin || isSpace(command[i - 1])) &&
      i + 2 < command.length &&
      isSpace(command[i + 2]);
    if (alone && quoteState(command, i) === null) return true;
    i = command.indexOf('--', i + 1);
  }
  return false;
}

function classifyAt(command, value, start) {
  const end = start + value.length;
  const state = quoteState(command, start);
  if (state === null) {
    for (const c of value) {
      if (ACTIVE_UNQUOTED.has(c)) return STRUCTURE;
    }
  } else if (state === "'") {
    if (value.includes("'")) return STRUCTURE;
  } else {
    for (const c of value) {
      if (ACTIVE_IN_DOUBLE.has(c)) return STRUCTURE;
    }
  }
  if ((start > 0 && isAlnum(command[start - 1])) || (end < command.length && isAlnum(command[end]))) {
    return null;
  }
  if (state === null) {
    const parts = value.trim().split(/\s+/).filter(Boolean);
    const startsDash = value.startsWith('-') && (start === 0 || isSpace(command[start - 1]));
    const extraDash = parts.slice(1).some((p) => p.startsWith('-'));
    if ((startsDash || extraDash) && !afterEndOfOptions(command, start)) {
      return OPTION;
    }
    if (/\s/.test(value)) {
      return ARGUMENT;
    }
  }
  return WORD;
}

function classifyShell(command, value) {
  if (!value || !command || !command.includes(value)) return null;
  let worst = null;
  let start = command.indexOf(value);
  while (start !== -1) {
    const verdict = classifyAt(command, value, start);
    if (rank(verdict) > rank(worst)) {
      worst = verdict;
      if (worst === STRUCTURE) break;
    }
    start = command.indexOf(value, start + 1);
  }
  return worst;
}

function classifyArgv(argv, value, skip = []) {
  if (!Array.isArray(argv) || !value) return null;
  const skipSet = new Set(skip);
  const ddIdx = argv.indexOf('--');
  const optionsEnd = ddIdx !== -1 ? ddIdx : argv.length;
  let worst = null;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = String(argv[i] || '');
    if (skipSet.has(i) || !arg.includes(value)) continue;
    let verdict = null;
    if (i === 0 && (arg === value || arg.endsWith(`/${value}`) || arg.endsWith(`\\${value}`))) {
      verdict = EXECUTABLE;
    } else if (arg === value && value.startsWith('-') && i <= optionsEnd) {
      verdict = OPTION;
    } else {
      continue;
    }
    if (rank(verdict) > rank(worst)) {
      worst = verdict;
    }
  }
  return worst;
}

module.exports = {
  STRUCTURE,
  EXECUTABLE,
  WORD,
  ARGUMENT,
  OPTION,
  rank,
  hasMeta,
  quoteState,
  isBroken,
  classifyShell,
  classifyArgv,
};
