#!/usr/bin/env python3
"""Render real Claude Code stream-json transcripts as terminal-style HTML.
Usage: render.py OUT_PREFIX PART...   PART = "user:TEXT" | "file:TRANSCRIPT.jsonl[:SKIP_TOOLS...]"
Wording is never changed. Only: absolute temp paths -> ~, and long tool output is cut
with a visible "…" line (ELIDE rules below)."""
import json, os, re, sys, html

# The directory that held the agent's HOME (agenthome/) and working directory (work/).
SCRATCH = os.environ.get('CAPTURE_DIR', '/tmp/capture')
def clean(s):
    s = s.replace(SCRATCH + '/agenthome', '~').replace(SCRATCH + '/work', '~/work')
    s = re.sub(r'/tmp/claude-[0-9]+/[^\s]*?/tasks/', '~/tasks/', s)
    s = s.replace('cd /tmp &&', 'cd ~ &&')
    s = re.sub(r'(?<![\w.~])/tmp/', '~/', s)
    return s

def inline(t):
    t = html.escape(t)
    t = re.sub(r'`([^`]+)`', r'<code>\1</code>', t)
    t = re.sub(r'\*\*([^*]+)\*\*', r'<b>\1</b>', t)
    return t

def md(text):
    out, lst = [], None
    for ln in text.split('\n'):
        m = re.match(r'^(\s*)([-*]|\d+\.) (.*)$', ln)
        if m:
            tag = 'ol' if m.group(2)[0].isdigit() else 'ul'
            if lst != tag:
                if lst: out.append('</%s>' % lst)
                out.append('<%s>' % tag); lst = tag
            out.append('<li>%s</li>' % inline(m.group(3)))
            continue
        if lst: out.append('</%s>' % lst); lst = None
        out.append('<p>%s</p>' % inline(ln) if ln.strip() else '')
    if lst: out.append('</%s>' % lst)
    return '\n'.join(out)

def elide(out, keep_head=None, keep_tail=0):
    lines = out.split('\n')
    if keep_head is None or len(lines) <= keep_head + keep_tail: return out
    cut = lines[:keep_head] + ['…'] + (lines[-keep_tail:] if keep_tail else [])
    return '\n'.join(cut)

def events(path):
    uses, evs = {}, []
    for l in open(path):
        d = json.loads(l)
        m = d.get('message')
        if not isinstance(m, dict) or not isinstance(m.get('content'), list): continue
        for b in m['content']:
            if b['type'] == 'text' and d['type'] == 'assistant':
                evs.append(('text', b['text']))
            elif b['type'] == 'tool_use':
                evs.append(('tool', b['input'].get('command', ''), b['id']))
            elif b['type'] == 'tool_result':
                r = b.get('content'); r = r if isinstance(r, str) else '\n'.join(x.get('text', '') for x in r)
                evs.append(('result', r, b['tool_use_id']))
    return evs

# which tool results get shortened: by the first words of the command
def shorten(cmd, res):
    if 'SKILL.md' in cmd and res.startswith('---'): return elide(res, 4)
    if 'kubectl get events' in cmd:
        head, sep, ev = res.partition('\n---\n')
        el = ev.split('\n')
        return head + sep + '\n'.join(el[:1] + ['…'] + el[-2:])
    return res

def build(parts, theme):
    body = []
    for p in parts:
        kind, _, arg = p.partition(':')
        if kind == 'user':
            body.append('<div class="you"><span class="ps">&gt;</span> %s</div>' % html.escape(arg))
        elif kind == 'note':
            body.append('<div class="note">%s</div>' % html.escape(arg))
        elif kind == 'shell':
            body.append('<div class="you"><span class="ps">$</span> %s</div>' % html.escape(arg))
        else:
            cmds = {}
            path, *opts = arg.split('|')
            evs = events(path)
            for o in opts:
                k, _, v = o.partition('=')
                idx = next(i for i, e in enumerate(evs) if e[0] == 'text' and v in e[1])
                evs = evs[:idx + 1] if k == 'stop_after' else evs[idx + 1:]
            for e in evs:
                if e[0] == 'text':
                    body.append('<div class="say"><span class="dot">●</span><div>%s</div></div>' % md(clean(e[1])))
                elif e[0] == 'tool':
                    cmds[e[2]] = e[1]
                    c = clean(e[1])
                    body.append('<div class="tool"><span class="dot g">●</span><div><b>Bash</b>(<pre class="cmd">%s</pre>)</div></div>' % html.escape(c))
                else:
                    res = clean(shorten(cmds.get(e[2], ''), e[1]))
                    body.append('<div class="res"><span class="ell">⎿</span><pre>%s</pre></div>' % html.escape(res.rstrip('\n')))
    css = THEMES[theme] + BASE
    return '<!doctype html><meta charset=utf-8><style>%s</style><body><div class="win"><div class="bar"><i></i><i></i><i></i><span>ops-agent · Claude Code</span></div><div class="term">%s</div></div>' % (css, '\n'.join(body))

THEMES = {
 'light': ':root{--bg:#f4f5f7;--win:#ffffff;--bar:#e9ebef;--fg:#1f2430;--dim:#6b7280;--code:#eef0f4;--g:#1a7f37;--ps:#8a6d1f;--bd:#d6d9e0}',
 'dark': ':root{--bg:#0f1115;--win:#171a21;--bar:#1f232c;--fg:#e4e7ee;--dim:#8b93a3;--code:#232833;--g:#4cc26b;--ps:#d9b24c;--bd:#2c313c}',
}
BASE = '''
*{box-sizing:border-box}body{margin:0;background:var(--bg);padding:28px 32px;width:1280px}
.win{margin-bottom:28px;background:var(--win);border:1px solid var(--bd);border-radius:10px;overflow:hidden}
.bar{background:var(--bar);padding:9px 14px;display:flex;gap:7px;align-items:center;border-bottom:1px solid var(--bd)}
.bar i{width:11px;height:11px;border-radius:50%;background:var(--dim);opacity:.45;display:block}
.bar span{margin-left:12px;color:var(--dim);font:13px ui-monospace,Menlo,Consolas,"DejaVu Sans Mono",monospace}
.term{padding:20px 24px 24px;color:var(--fg);font:15px/1.5 ui-monospace,Menlo,Consolas,"DejaVu Sans Mono",monospace}
.you{margin:0 0 14px;white-space:pre-wrap;word-break:break-word;font-weight:600}.ps{color:var(--ps)}
.say,.tool{display:flex;gap:10px;margin:12px 0 4px}.dot{color:var(--fg)}.dot.g{color:var(--g)}
.say p{margin:0 0 6px}.say ul,.say ol{margin:0 0 6px;padding-left:22px}.say li{margin:2px 0}
code{background:var(--code);padding:1px 5px;border-radius:4px}
pre{margin:0;font:inherit;white-space:pre-wrap;word-break:break-all}
.cmd{display:inline;white-space:pre-wrap;word-break:break-all}
.res{display:flex;gap:10px;color:var(--dim);margin:2px 0 6px 2px}.res pre{white-space:pre-wrap;font-size:13px;line-height:1.45;word-break:break-all}
.ell{color:var(--dim)}
.note{margin:14px 0 6px;padding:8px 12px;border-left:3px solid var(--ps);background:var(--code);color:var(--fg);font-style:italic}
'''

if __name__ == '__main__':
    prefix, parts = sys.argv[1], sys.argv[2:]
    for th in ('light', 'dark'):
        open('%s-%s.html' % (prefix, th), 'w').write(build(parts, th))
