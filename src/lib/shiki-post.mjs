import { createHighlighterCoreSync } from 'shiki/core'
import { createJavaScriptRegexEngine } from 'shiki/engine/javascript'
import asm from '@shikijs/langs/asm'
import c from '@shikijs/langs/c'
import cpp from '@shikijs/langs/cpp'
import python from '@shikijs/langs/python'
import bash from '@shikijs/langs/bash'
import javascript from '@shikijs/langs/javascript'
import typescript from '@shikijs/langs/typescript'
import rust from '@shikijs/langs/rust'
import json from '@shikijs/langs/json'

/**
 * Shared code-block renderer for every writeup.
 *
 * The remark plugin turns each fenced block into the `.code` markup the CSS
 * styles; source languages go through Shiki, debugger transcripts through the
 * local tokenizer, and anything unknown stays plain escaped text.
 */

const LANGS = {
  asm: 'asm',
  nasm: 'asm',
  c: 'c',
  cpp: 'cpp',
  cxx: 'cpp',
  h: 'c',
  py: 'python',
  python: 'python',
  sh: 'bash',
  shell: 'bash',
  bash: 'bash',
  js: 'javascript',
  javascript: 'javascript',
  ts: 'typescript',
  typescript: 'typescript',
  rs: 'rust',
  rust: 'rust',
  json: 'json',
  gdb: 'text',
  gef: 'text',
  pwndbg: 'text',
  console: 'text',
  text: 'text',
  txt: 'text',
  plaintext: 'text',
  plain: 'text',
}

// debugger transcripts: coloured by the local tokenizer, not by Shiki
const TERMINAL = new Set(['gdb', 'gef', 'pwndbg', 'console', 'text', 'txt', 'plaintext', 'plain'])

const LIGHT = {
  name: 'w6rst-light',
  type: 'light',
  colors: { 'editor.background': '#f4ecd9', 'editor.foreground': '#241f19' },
  settings: [
    { settings: { background: '#f4ecd9', foreground: '#241f19' } },
    { scope: ['comment', 'punctuation.definition.comment'], settings: { foreground: '#776851', fontStyle: 'italic' } },
    { scope: ['keyword', 'storage', 'storage.type', 'keyword.control', 'keyword.operator.new'], settings: { foreground: '#a33218' } },
    { scope: ['string', 'string.quoted', 'punctuation.definition.string', 'string.unquoted'], settings: { foreground: '#2a6450' } },
    { scope: ['constant.numeric', 'constant.language', 'constant.character', 'constant.other'], settings: { foreground: '#7a5408' } },
    { scope: ['entity.name.function', 'support.function', 'meta.function-call', 'variable.function'], settings: { foreground: '#2c5373' } },
    { scope: ['entity.name.type', 'entity.name.class', 'support.type', 'support.class'], settings: { foreground: '#5b3f7a' } },
    { scope: ['punctuation', 'meta.brace', 'keyword.operator'], settings: { foreground: '#6a5c49' } },
    { scope: ['entity.name.tag', 'variable.parameter', 'variable.other.member'], settings: { foreground: '#6b4a1e' } },
    { scope: ['keyword.operator.word.mnemonic'], settings: { foreground: '#2c5373' } },
    { scope: ['constant.language.register'], settings: { foreground: '#5b3f7a' } },
    { scope: ['invalid'], settings: { foreground: '#b5301c' } },
  ],
}

const DARK = {
  name: 'w6rst-dark',
  type: 'dark',
  colors: { 'editor.background': '#14171c', 'editor.foreground': '#d9d4c8' },
  settings: [
    { settings: { background: '#14171c', foreground: '#d9d4c8' } },
    { scope: ['comment', 'punctuation.definition.comment'], settings: { foreground: '#7d8796', fontStyle: 'italic' } },
    { scope: ['keyword', 'storage', 'storage.type', 'keyword.control', 'keyword.operator.new'], settings: { foreground: '#e0836c' } },
    { scope: ['string', 'string.quoted', 'punctuation.definition.string', 'string.unquoted'], settings: { foreground: '#96bfa4' } },
    { scope: ['constant.numeric', 'constant.language', 'constant.character', 'constant.other'], settings: { foreground: '#d9b26a' } },
    { scope: ['entity.name.function', 'support.function', 'meta.function-call', 'variable.function'], settings: { foreground: '#8ab4d4' } },
    { scope: ['entity.name.type', 'entity.name.class', 'support.type', 'support.class'], settings: { foreground: '#c6b3e0' } },
    { scope: ['punctuation', 'meta.brace', 'keyword.operator'], settings: { foreground: '#97a0ae' } },
    { scope: ['entity.name.tag', 'variable.parameter', 'variable.other.member'], settings: { foreground: '#d9c8a8' } },
    { scope: ['keyword.operator.word.mnemonic'], settings: { foreground: '#8ab4d4' } },
    { scope: ['constant.language.register'], settings: { foreground: '#c6b3e0' } },
    { scope: ['invalid'], settings: { foreground: '#ff6b6b' } },
  ],
}

const highlighter = createHighlighterCoreSync({
  themes: [LIGHT, DARK],
  langs: [asm, c, cpp, python, bash, javascript, typescript, rust, json],
  engine: createJavaScriptRegexEngine(),
})

const escapeHtml = (s) =>
  s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;')

/* ---------- debugger transcripts ---------- */
/**
 * pwndbg and GEF paint their output themselves, so a grammar is the wrong
 * tool. This walks each line and tags the things a debugger actually shows:
 * prompts, addresses, registers, symbol names, annotations and box drawing.
 * Order matters: the first pattern to match a slice wins.
 */
const GDB_RULES = [
  // prompt: pwndbg>  gef➤  (gdb)  ─────
  [/^(pwndbg>|gef➤|gef>|\(gdb\))\s?/, 'g-prompt'],
  // annotations pwndbg prints after the value: <--, ; comment
  [/(<--?[^\n]*)|(;[^\n]*)/, 'g-note'],
  // addresses and hex values
  [/\b0x[0-9a-fA-F]+\b/, 'g-addr'],
  // registers
  [/\b(r[a-z0-9]{1,2}|e[a-z]{2}|[re]?[abcd]x|[re]?(si|di|bp|sp|ip)|[re]?flags?|fs|gs|cs|ss|ds|xmm\d+)\b/, 'g-reg'],
  // numbers, including pwndbg's decimal columns
  [/\b\d+(\.\d+)?\b/, 'g-num'],
  // quoted strings and symbol-ish words
  [/"[^"]*"/, 'g-str'],
  [/\b(main|vuln|win|system|malloc|free|puts|printf|read|gets|__libc_start_main|_start|tcache|unsorted|fastbin|heap|stack|bss|data|text|libc|ld)\b/, 'g-sym'],
]

function highlightTranscript(src) {
  return src
    .split("\n")
    .map((line) => {
      // box drawing / banner lines stay as they are
      if (/^[\s─═│┌┐└┘├┤┬┴┼╭╮╰╯━┃▀▄▔▕]+$/.test(line) && line.trim()) {
        return `<span class="line g-box">${escapeHtml(line)}</span>`
      }
      let out = ""
      let plain = ""
      let i = 0
      const flush = () => {
        if (plain) { out += escapeHtml(plain); plain = "" }
      }
      while (i < line.length) {
        let hit = null
        for (const [re, cls] of GDB_RULES) {
          re.lastIndex = i
          const m = re.exec(line)
          if (m && m.index === i && m[0].length) { hit = [m[0], cls]; break }
        }
        if (hit) {
          flush()
          out += `<span class="${hit[1]}">${escapeHtml(hit[0])}</span>`
          i += hit[0].length
        } else {
          plain += line[i]
          i += 1
        }
      }
      flush()
      return `<span class="line">${out}</span>`
    })
    .join("\n")
}

/* ---------- block renderer ---------- */
export function renderCodeBlock(value, opts = {}) {
  const raw = (opts.lang || '').toLowerCase()
  const lang = LANGS[raw]
  const isTerminal = TERMINAL.has(raw)
  const title = opts.title ?? raw

  const body = isTerminal
    ? `<pre class="transcript"><code>${highlightTranscript(value)}</code></pre>`
    : lang
      ? highlighter.codeToHtml(value, {
          lang,
          themes: { light: 'w6rst-light', dark: 'w6rst-dark' },
        })
      : `<pre><code>${escapeHtml(value)}</code></pre>`

  const cap =
    opts.header === false
      ? ''
      : `<div class="code-cap">${title ? `<span>${escapeHtml(title)}</span>` : ''}` +
        `<button class="code-copy" type="button" aria-label="Copy code">copy</button></div>`

  return (
    `<div class="code" data-lang="${escapeHtml(lang || 'text')}"` +
    `${isTerminal ? ' data-kind="terminal"' : ''}>${cap}${body}</div>`
  )
}

/* ---------- remark plugin: every fenced block ---------- */
export function satteriShikiPost() {
  return {
    name: 'w6rst-shiki-post',
    code(node, c) {
      const raw = (node.lang || '').toLowerCase()
      const meta = node.meta || ''
      const noHeader = /\bnoheader\b/.test(meta)
      const title = /title="([^"]*)"/.exec(meta)?.[1]
      c.replaceNode(node, {
        type: 'html',
        value: renderCodeBlock(node.value, { lang: raw, title, header: !noHeader }),
      })
    },
  }
}
