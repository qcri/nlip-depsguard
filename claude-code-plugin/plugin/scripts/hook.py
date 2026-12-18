#!/usr/bin/env python3
"""
hook.py - the Claude Code hook of the nlip-depsguard plugin: it asks the dependency guard before a shell command that installs
packages runs.

Claude Code runs a PreToolUse hook before each tool call and hands it the call as JSON on standard input.  This hook takes the
shell commands (the Bash, PowerShell and Monitor tools), sends each one to the guard as an NLIP text message (docs/nlip-interface.md
of the nlip-depsguard repository) and answers Claude Code in the way it understands:

    what the guard says        what the hook does                                   what Claude Code then does
    no install in the command  nothing: exit 0, no output                          carries on as it always does
    allow                      one line of text (systemMessage), exit 0             carries on as it always does
    warn                       permissionDecision "ask", with the reasons           asks the person, who sees the reasons
    warn, in a mode where      exit 2, the reasons on standard error, and that a    does not run it; the model reads the reasons
      nobody may be asked      person must approve the install outside that mode
    block                      exit 2, the reasons on standard error                does not run it; the model reads the reasons
    cannot be told             an install-looking command: as block; any other: as allow

The hook never answers "allow" to Claude Code.  That would switch off the person's own permission prompts for the command; a
clean verdict leaves the decision where it was.  The modes where nobody may be asked are bypassPermissions, dontAsk and plan, and
any mode the hook does not know (see ASKING_MODES below): there a question could pass unseen.

Fails closed.  Claude Code's own rule for a hook that fails (it cannot start, it runs too long, it exits with a code other than
0 or 2, or it prints JSON that cannot be read) is to run the command anyway.  So this hook has no way to fail that way: whatever
goes wrong inside it ends in exit 2, and the plugin's hooks/hooks.json adds "onFailure": "block", for a failure it cannot
catch itself, and `|| exit 2` for versions of Claude Code that do not know that key (it needs 2.1.295 or later).  On those
versions a hook that Claude Code stops waiting for still lets the command run, because the shell is stopped with the hook and
nothing is left to exit 2; the hook's own time limit is shorter than Claude Code's, so that it answers first.  When the guard
cannot be asked (not running, a wrong token or certificate, no answer in time, an answer that makes no sense) a command that
looks like an install is refused and any other command is passed with a note, so that a guard that is down does not stop every `ls`.

It needs Python 3.8 or newer and nothing else: no package of this project and no third-party library, because it starts anew for
every command.  It trusts only what it is given: the answer of the guard is read as data, never run, and anything it prints is
stripped of control characters and cut to a length.

This file is a copy of nlip_depsguard/claude_code_hook.py of the nlip-depsguard repository, with three changes: it finds the
plugin's own guard (guard_address below), it adds one line per shell command to the session's counts ("the session's counts"
below), and the plugin's hooks/hooks.json takes the place of the settings that claude_code_hook.py --print-settings prints.

Settings, from the environment:
    NLIP_GUARD_URL           where the guard is.  Unset: in the plugin, the address that the plugin's guard wrote into guard.json
                             in the plugin's data folder (CLAUDE_PLUGIN_DATA) when it started; outside it, http://127.0.0.1:8765
    NLIP_GUARD_TOKEN         its access token, or NLIP_GUARD_TOKEN_FILE: a file with it (never sent over plain http to another machine)
    NLIP_GUARD_CA_FILE       the certificate authority of its https certificate; that one only is trusted
    NLIP_GUARD_HOOK_TIMEOUT  seconds to wait for the guard (default 50, at most 55; Claude Code is told to wait 60)
    NLIP_GUARD_HOOK_WARN     what a warn becomes: "ask" (default: the person is asked, but refused where nobody may be) or "deny"
    NLIP_GUARD_STATS         "off": keep no counts

    python3 -I scripts/hook.py --check     one question to the guard that needs no registry: does the setup work?
"""
import ipaddress
import json
import os
import re
import socket
import ssl
import sys
import threading
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from collections import namedtuple

DEFAULT_URL = "http://127.0.0.1:8765"                # outside the plugin
GUARD_FILE = "guard.json"                           # in the plugin's data folder: the state of its guard, and its address
# The tools whose input is a command line: Bash, PowerShell, and Monitor, which runs a shell command in the background ("The script runs
# in the same shell environment as Bash", its own description).  With Monitor in the matcher, Claude Code 2.1.318 hands the hook a
# Monitor call as tool_name "Monitor" (and no longer as "Bash"); without it, versions before 2.1.314 ran no Bash hook on Monitor's
# commands at all (its changelog, 2.1.314: "Fixed hooks matching Bash not running on shell commands started by the Monitor tool").
SHELL_TOOLS = ("Bash", "PowerShell", "Monitor")
MAX_INPUT = 8 * 1024 * 1024                     # most that is read from Claude Code
MAX_REPLY = 2 * 1024 * 1024                     # most that is read from the guard
DEFAULT_WAIT = 50.0                             # seconds to wait for the guard ...
SETTINGS_TIMEOUT = 60                           # ... and what hooks/hooks.json tells Claude Code to wait for the hook: more
MAX_WAIT = SETTINGS_TIMEOUT - 5                 # the longest wait that can be set: the hook must answer before Claude Code stops waiting
SHOWN_VERDICTS, SHOWN_REASONS, SHOWN_CHARS = 6, 4, 400
RANK = {"allow": 0, "warn": 1, "block": 2}

Outcome = namedtuple("Outcome", "code out err")     # exit code; JSON for standard output or None; text for standard error


class Unavailable(Exception):
    """The guard could not be asked, or its answer cannot be used.  The text says why, for a person: no paths, no secrets."""


class TooLarge(Unavailable):
    """The guard turned the message away for its size."""


# ---- what is printed --------------------------------------------------------------------------------------------------------

def clean(value, limit=SHOWN_CHARS) -> str:
    """Printable, on one line and short: the text of a verdict comes from services that this hook does not control, and goes
    to a terminal and to a model.  Control characters, format marks (direction changes, zero-width characters) and separators
    become spaces."""
    text = "".join(" " if unicodedata.category(c)[0] in "CZ" else c for c in str(value))
    text = " ".join(text.split())
    return text if len(text) <= limit else text[:limit - 3] + "..."


def refuse(text) -> Outcome:
    return Outcome(2, None, text)


def ask_the_person(text) -> Outcome:
    return Outcome(0, {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "ask",
                                              "permissionDecisionReason": text}}, "")


def say(text) -> Outcome:
    return Outcome(0, {"systemMessage": text}, "")


NOTHING = Outcome(0, None, "")


def label(v: dict) -> str:
    r = v["request"] if isinstance(v.get("request"), dict) else {}
    version = r.get("version_resolved")
    extras = [clean(e, 40) for e in (r.get("extras") if isinstance(r.get("extras"), list) else [])[:8] if isinstance(e, str)]
    return (f'{clean(r.get("ecosystem", "?"), 16)}:{clean(r.get("name", "?"), 120)}' + (f'[{",".join(extras)}]' if extras else "")
            + (f"=={clean(version, 60)}" if version else ""))      # requests[socks]: what the extra adds was vetted too


def reasons_of(v: dict) -> str:
    reasons = [clean(x) for x in (v.get("reasons") if isinstance(v.get("reasons"), list) else []) if isinstance(x, str)]
    shown = "; ".join(reasons[:SHOWN_REASONS]) or "no reason was given"
    return shown + (f"; and {len(reasons) - SHOWN_REASONS} more" if len(reasons) > SHOWN_REASONS else "")


# How the guard's own wording (guard.LOOKALIKE_KINDS) calls the five ways a name can differ from a popular one; the hook stands alone
# and cannot import it.  tests/test_hook.py checks that the two agree.
KIND_WORDS = {"substitution": "one letter differs", "insertion": "one letter more", "deletion": "one letter fewer",
              "transposition": "two letters swapped", "separator": "only the hyphens differ"}


def did_you_mean(v: dict) -> str:
    """For a block: the very popular package the name is one slip from, when the guard says so.  A name that does not exist is the usual
    case, and the model can fix it itself.  Only the name (through clean) and a word from the fixed table above are used."""
    look = v.get("lookalike")
    if v.get("decision") != "block" or not isinstance(look, dict) or not isinstance(look.get("of"), str) or not look["of"].strip():
        return ""
    kind = KIND_WORDS.get(look.get("kind")) if isinstance(look.get("kind"), str) else None
    return f" Did you mean {clean(look['of'], 80)}?" + (f" ({kind})" if kind else "")


def listing(verdicts, wanted) -> str:
    rows = [v for v in verdicts if v["decision"] in wanted]
    lines = [f'  {v["decision"].upper()} {label(v)}: {reasons_of(v)}{did_you_mean(v)}' for v in rows[:SHOWN_VERDICTS]]
    if len(rows) > SHOWN_VERDICTS:
        lines.append(f"  ... and {len(rows) - SHOWN_VERDICTS} more")
    return "\n".join(lines)


# ---- reading a command ------------------------------------------------------------------------------------------------------

# Only for the case that the guard cannot be asked, and wider than the guard's own reader (guard.requests_from_text) on purpose:
# whatever that reads as an install this must recognise, and more forms besides.  A command it takes for an install, when the guard
# is out of reach, is refused; one it does not take for one is passed.
#
# An install here is a command that installs, adds, syncs, updates or downloads packages, or fetches a package and runs it: with pip
# (also by a path or a version, as `python -m pip` or `-mpip`, or with its name quoted or escaped), uv, poetry, pdm, rye, pipenv,
# hatch, pip-sync, pipx, setup.py, npm, pnpm, yarn, bun, conda, mamba, micromamba, pixi, cargo or go; and a command that sets the
# index later installs come from (pip config set or edit, pdm config pypi.url), which the guard reads as an install from it.  A
# command that runs or builds a project from its lock file (`uv run pytest`, `npm test`, `cargo build`, `go build`) is not taken for
# one, so that a guard that is down does not stop every test run.  Each pattern is matched in time linear in the length of the command.
# tests/test_hook.py checks that every command the guard's reader takes for an install in its tests is taken for one here too.
_ANY_USE = re.compile(r"\b(?:pipx|easy_install|uvx|npx|pnpx|bunx|pip-sync)\b", re.I)
# A word that names a folder or a file in a path or a URL is no tool and no verb here: uv/ and install.sh in curl -LsSf
# https://astral.sh/uv/install.sh | sh, bun.sh in curl -fsSL https://bun.sh/install | bash.  Such a script installs a tool, and
# the guard does not read it as a package install (docs/claude-code.md lists curl ... | sh as not looked into), so with the guard
# down it is not held back either.  pip.exe, pip.__main__, pip.main(...), pip._internal and pip3.12 are still pip.
_NOT_IN_A_PATH = r"(?![/\\]|\.(?!exe\b|_?_?main\b|_?_?main__\b|_internal\b|\d))"
_TOOL_AND_VERB = [                                                    # the verb comes after the tool, anywhere
    (re.compile(r"(?:\b|-[a-z]*m)pip[23]?\b" + _NOT_IN_A_PATH, re.I), re.compile(r"\b(?:install|download|wheel)\b" + _NOT_IN_A_PATH, re.I)),
    (re.compile(r"\b(?:uv|poetry|pdm|rye|pipenv)\b" + _NOT_IN_A_PATH, re.I),
     re.compile(r"\b(?:add|install|pip|tool|sync)\b" + _NOT_IN_A_PATH + r"|(?<![\w-])--with(?:-requirements|-editable)?(?![\w-])", re.I)),
    (re.compile(r"\b(?:npm|pnpm|yarn)\b" + _NOT_IN_A_PATH, re.I), re.compile(r"\b(?:install|i|add|ci|dlx)\b" + _NOT_IN_A_PATH, re.I)),
    (re.compile(r"\b(?:bun|pixi)\b" + _NOT_IN_A_PATH, re.I), re.compile(r"\b(?:add|install)\b" + _NOT_IN_A_PATH, re.I)),
    (re.compile(r"\b(?:conda|mamba|micromamba)\b" + _NOT_IN_A_PATH, re.I), re.compile(r"\b(?:install|create|update|upgrade)\b" + _NOT_IN_A_PATH, re.I)),
    (re.compile(r"\bcargo\b" + _NOT_IN_A_PATH, re.I), re.compile(r"\b(?:add|install|binstall|quickinstall)\b" + _NOT_IN_A_PATH, re.I)),
    (re.compile(r"\bgo\b" + _NOT_IN_A_PATH, re.I), re.compile(r"\b(?:get|install)\b" + _NOT_IN_A_PATH, re.I)),
]
# Up to twelve options between a tool and its verb, each with or without a value, and redirections (2>/dev/null, >log), as the guard
# reads them (guard._OPTION); a tool followed by more than twelve is taken for an install (_long_option_run), as the guard reports it.
_OPTION = (r"(?:[ \t]+-[^\s;&|<>]*(?:[ \t]+(?!\d+[<>])[^\s;&|<>-][^\s;&|<>]*)?"
           r"|(?:[ \t]+\d+|[ \t]*)(?:&>>?|[<>]{1,2}[&|]?)[ \t]*[^\s;&|<>]+)")
_OPTIONS = _OPTION + r"{0,12}[ \t]+"
_TOOL_NAME = re.compile(r"(?<![\w.-])(?:-[a-z]*m)?(?:pip(?:-?[23](?:\.\d+)?)?(?:\.__main__)?|pipx|pipenv|uv|poetry|pdm|rye|hatch|pixi|npm|pnpm|yarn|bun|cargo|go"
                        r"|conda|mamba|micromamba|setup\.py)(?:\.exe)?(?![\w.-])", re.I)
_LONG_RUN = re.compile(_OPTION + r"{13}")
_RUN = re.compile(_OPTION + r"*")
_A_VERB = re.compile(r"(?<![\w.-])(?:install|download|wheel|lock|sync|run|runpip|inject|tool|tools|env|create|add|update|upgrade|reinstall|exec"
                     r"|get|binstall|config|source|global|self|develop|pip|i|in|it|ci|ic|cit|x|a|up|dlx|init|innit)(?![\w.-])", re.I)


def _long_option_run(text: str) -> bool:
    """Whether a tool is followed by more than twelve options and then a word that may be its verb (or that word as the value of the
    last option): the guard reports such a command as one it cannot vet (guard._long_option_runs).  Each run of options is looked at
    once, so this takes time linear in the length of the text."""
    covered = 0
    if text.count("-") + text.count(">") + text.count("<") <= 12:
        return False                                                      # (most commands: too few options for a run that long)
    for t in _TOOL_NAME.finditer(text):
        if t.start() < covered:
            continue
        covered = _RUN.match(text, t.end()).end()
        if _LONG_RUN.match(text, t.end()):
            last = [w for w in text[max(t.end(), covered - 64):covered].split()[-1:] if w[:1] != "-"]
            if any(_A_VERB.fullmatch(w) for w in last + text[covered:covered + 64].split()[:1]):
                return True
    return False
# npm's, pnpm's, yarn's and bun's own words for installing (npm 11.5.1's cmd-list.js: the aliases and abbreviations of install,
# install-test, ci, install-ci-test, exec, init and update), after up to twelve options, each with or without a value, as the guard
# reads them (guard._JS_VERBS; tests/test_hook.py checks that the two lists agree).  npm init (and npm create) installs
# something only when a word that is not an option follows: npm init vite runs create-vite, npm init -y writes a package.json.
_JS_VERBS = {
    "npm": "add i in ins inst insta instal install isnt isnta isntal isntall install-t install-te install-tes install-test it ci "
           "clean-install ic install-cl install-cle install-clea install-clean isntall- isntall-c isntall-cl isntall-cle isntall-clea "
           "isntall-clean cit clean-install- clean-install-t clean-install-te clean-install-tes clean-install-test install-ci "
           "install-ci- install-ci-t install-ci-te install-ci-tes install-ci-test si sit exe exec x ud udp udpa udpat udpate up upd "
           "upda updat update upg upgr upgra upgrad upgrade cr cre crea creat create ini init inn inni innit",
    "pnpm": "i install it install-test add dlx create up update upgrade", "yarn": "add install dlx create up upgrade upgrade-interactive",
    "bun": "a add i install x create update"}
_JS_NEEDS_A_NAME = "cr cre crea creat create ini init inn inni innit"         # npm's words for init
# The options yarn takes with a value (guard._YARN_VALUE and guard._YARN_REMOTE: yarn 1's src/cli/index.js), so that a bare yarn with
# options (yarn --network-timeout 600000) is taken for the install of the lock file that it is.
_YARN_VALUE = ("--cwd --mutex --modules-folder --mode --link-folder --global-folder --preferred-cache-folder --cache-folder --proxy "
               "--https-proxy --network-concurrency --network-timeout --otp --registry --use-yarnrc")
_JS_OPTIONS = _OPTIONS


def _js_words(words) -> str:
    return "(?:" + "|".join(re.escape(w) for w in sorted(words, key=len, reverse=True)) + r")(?![\w-])"


_JS_VERB = re.compile("|".join(
    r"\b" + tool + _JS_OPTIONS + (_js_words(words.split()) if tool != "npm" else "(?:" + _js_words(set(words.split()) - set(_JS_NEEDS_A_NAME.split()))
                                   + "|" + _js_words(_JS_NEEDS_A_NAME.split()) + r"(?:[ \t]+-[^\s;&|#]*){0,12}[ \t]+[^\s;&|#-])")
    for tool, words in _JS_VERBS.items()), re.I)
_TOOL_THEN_VERB = re.compile(          # the verb right after the tool: words that are common elsewhere too (npm's, pnpm's, yarn's and bun's
                                       # are in _JS_VERB)
    r"\b(?:poetry|pdm|pipenv)" + _OPTIONS + r"(?:self[ \t]+)?(?:update|upgrade)\b"            # poetry self update: poetry itself
    r"|\bnpm" + _OPTIONS + r"audit" + _OPTIONS + r"fix\b"                         # npm audit fix installs the versions it picks
    r"|(?:\b|-[a-z]*m)pip[23]?(?:\.\d+)?" + _OPTIONS + r"lock\b"                # pip lock resolves what it names, as pip install does
    r"|\byarn[ \t]*(?:$|[;&|)\n#])"                                   # a bare yarn installs what the lock file names,
    r"|\byarn(?:[ \t]+(?:--(?:" + "|".join(o[2:] for o in _YARN_VALUE.split()) + r")(?:=[^\s;&|)#]*|[ \t]+[^\s;&|)#-][^\s;&|)#]*)"   # options
    r"|-(?!-?(?:v|V|h|version|help)(?=[\s;&|)#]|$))[^\s;&|)#]*)){1,24}[ \t]*(?:$|[;&|)\n#])"                # (not --version)
    r"|\bpixi" + _OPTIONS + r"(?:exec|update|upgrade|global[ \t]+(?:update|upgrade|sync))\b"
    r"|\b(?:conda|mamba|micromamba)" + _OPTIONS + r"(?:env[ \t]+)?(?:create|update|upgrade)\b"
    r"|\bgo" + _OPTIONS + r"run(?:[ \t]+-\S*(?:[ \t]+[^\s;&|@-][^\s;&|@]*)?){0,12}[ \t]+(?!-)[^\s;&|@]+@"    # go run <module>@<version>
    r"|\bsetup\.py,?(?:[ \t]+[^\s,;&|]+,?){0,12}?[ \t]+(?:install|develop)\b"   # fetches what install_requires names (also in a list,
                                                                                # and after other commands: setup.py build install)
    r"|\bhatch" + _OPTIONS + r"env[ \t]+create\b",
    re.I)
# Commands that install nothing themselves but set the index later installs come from, as the guard reads them: pip config edit,
# pip config set of an index or of --find-links, pdm config pypi.url, npm config set registry.  Each word comes after the one before
# it, anywhere.
_PIP = re.compile(r"(?:\b|-[a-z]*m)pip[23]?\b", re.I)
_SETS_AN_INDEX = [
    (_PIP, re.compile(r"\bconfig\b", re.I), re.compile(r"\bedit\b", re.I)),
    (_PIP, re.compile(r"\bconfig\b", re.I), re.compile(r"\bset\b", re.I), re.compile(r"index|find.?links|pypi", re.I)),
    (re.compile(r"\bpdm\b", re.I), re.compile(r"\bconfig\b", re.I), re.compile(r"\bpypi\.[\w.-]*url\b", re.I)),
    # npm config set registry URL (npm set, npm c set), pnpm's and yarn's (npmRegistryServer in yarn 2 and later), and a configuration
    # file that can name one
    (re.compile(r"\b(?:npm|pnpm|yarn)\b", re.I), re.compile(r"\bset\b", re.I),
     re.compile(r"registry|npmRegistryServer|userconfig|globalconfig", re.I)),
]
# A configuration file of the installers, or a shell's start-up file, written to with an index setting in the command (as the guard
# reads it, guard._config_writes): printf '[global]\nindex-url=URL' > pip.conf, echo 'export PIP_INDEX_URL=URL' >> ~/.bashrc.
_CONFIG_WRITE = re.compile(r"""(?:>>?|\btee(?:[ \t]+-a)?)[ \t]*["']?[^\s;&|"'<>]*?(?:pip\.conf|pip\.ini|uv\.toml|pyproject\.toml|pdm\.toml"""
                           r"""|\.npmrc|\.yarnrc|\.condarc|\.bashrc|\.bash_profile|\.profile|\.zshrc|\.zprofile|\.zshenv|\.envrc|\.env)""", re.I)
_INDEX_KEY = re.compile(r"""(?:extra[-_])?index[-_]url|find[-_]links|\[\[(?:tool\.uv\.)?index\]\]|\[\[tool\.(?:poetry|pdm)\.source\]\]"""
                        r"""|(?<![\w-])(?:@[\w.-]+:)?registry[ \t]*[=:]|npmRegistryServer|\bPIP_(?:EXTRA_)?INDEX_URL|\bUV_(?:DEFAULT_|EXTRA_)?INDEX"""
                        r"""|\bPIP_CONFIG_FILE|\bnpm_config_registry|channel_alias|(?<![\w-])channels[ \t]*:""", re.I)
# What the shell joins into one word: quotes, a backslash, a backtick, $'' and $"", a backslash at the end of a line.  `pi''p` is pip.
_JOINED = re.compile(r"\\\n|\$(?=['\"])|['\"\\`]")
# What the shell builds when the command runs, as the guard reads it (guard._built_words): $IFS is a blank, {pip,install,x} is three
# words, ${X:-pip} is its default, $(echo pip) and $(printf pip) are what they print, and any other $(...), `...` and ${...} is
# nothing: p$(true)ip install x is pip install x.
_IFS = re.compile(r"\$\{IFS\}|\$IFS(?!\w)")
_BRACES = re.compile(r"\{([\w.-]+(?:,[\w.-]*)+)\}")
_DEFAULT = re.compile(r"\$\{[A-Za-z_]\w*:?[-=]([^{}\n]*)\}")
_ECHOED = re.compile(r"""(?:\$\(|`)[ \t]*(?:echo(?:[ \t]+-[nE]+)*|printf(?:[ \t]+--)?)[ \t]+(?:'([^'%\\\n]*)'|"([^"%\\$`\n]*)"|([^\s'"%\\$`()]*))"""
                     r"""[ \t]*[)`]""")
_EXPANSION = re.compile(r"""\$\((?:[^()\n]|\([^()\n]*\))*\)|`[^`\n]*`|\$\{[^{}\n]*\}""")


# Characters written as escapes, which printf, echo -e and $'...' print as the characters they are (guard._printed): \x70, \160, \0160
# and \u0070 are p, so that printf 'pip\x20install x' | sh and $'\x70ip' install x are seen.
_ESCAPE = re.compile(r"\\(x[0-9A-Fa-f]{1,2}|u[0-9A-Fa-f]{1,4}|U[0-9A-Fa-f]{1,8}|0?[0-7]{1,3})")


def _unescaped(text: str) -> str:
    def char(e):
        code = e.group(1)
        try:
            return chr(int(code[1:], 16) if code[0] in "xuU" else int(code, 8))
        except (ValueError, OverflowError):
            return e.group(0)
    return _ESCAPE.sub(char, text) if "\\" in text else text


def _built(command: str) -> str:
    text = _BRACES.sub(lambda b: " ".join(b.group(1).split(",")), _IFS.sub(" ", command))
    text = _ECHOED.sub(lambda e: next(g for g in e.groups() if g is not None), _DEFAULT.sub(lambda d: d.group(1), text))
    return _EXPANSION.sub("", text)


def _in_order(text: str, words) -> bool:
    """Whether each pattern matches after the one before it.  Each search starts where the one before ended, so this takes time
    linear in the length of the text."""
    at = 0
    for word in words:
        found = word.search(text, at)
        if not found:
            return False
        at = found.end()
    return True


def looks_like_install(command: str) -> bool:
    built = _built(_unescaped(command))
    texts = [command] + [t for t in (_JOINED.sub("", command), _JOINED.sub("", built)) if t != command]
    for text in texts:
        if _ANY_USE.search(text) or _TOOL_THEN_VERB.search(text) or _JS_VERB.search(text) or _long_option_run(text):
            return True
        if any(_in_order(text, pair) for pair in _TOOL_AND_VERB) or any(_in_order(text, words) for words in _SETS_AN_INDEX):
            return True                                                   # the verb comes after the tool, anywhere
        if _CONFIG_WRITE.search(text) and _INDEX_KEY.search(text):
            return True                                                   # an index written into pip.conf, .npmrc, ~/.bashrc ...
    return False


# ---- asking the guard -------------------------------------------------------------------------------------------------------

def is_loopback(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped                                          # ::ffff:127.0.0.1 is 127.0.0.1: some Python releases do not look through it
    return ip.is_loopback


def read_token(path) -> str:
    """The last field of the first line that is neither blank nor a comment ("token" or "name token": the guard's token file)."""
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    return line.split()[-1]
    except (OSError, UnicodeDecodeError):
        raise Unavailable("the token file (NLIP_GUARD_TOKEN_FILE) cannot be read")
    raise Unavailable("the token file (NLIP_GUARD_TOKEN_FILE) holds no token")


def plugin_guard(data: str) -> str:
    """The address of the plugin's own guard, from guard.json in the plugin's data folder.  session.py writes the file while it
    installs and starts the guard, and the guard writes its address there once it answers.  Raises Unavailable when there is no
    guard to ask, with the state that the file gives."""
    try:
        with open(os.path.join(data, GUARD_FILE), encoding="utf-8") as f:
            info = json.loads(f.read(65536))
    except FileNotFoundError:
        raise Unavailable("the plugin's guard has not been started; it starts when a Claude Code session starts")
    except (OSError, ValueError, UnicodeDecodeError):
        raise Unavailable("the plugin's guard file (guard.json) cannot be read")
    info = info if isinstance(info, dict) else {}
    state, url = info.get("state"), info.get("url")
    if state in ("installing", "starting"):
        raise Unavailable("the plugin's guard is still starting; on its first start it installs its Python packages first")
    if state == "failed":
        raise Unavailable("the plugin's guard could not start; /nlip-depsguard:stats shows why")
    if state != "running" or not isinstance(url, str):
        raise Unavailable("the plugin's guard is not running")
    try:
        host = urllib.parse.urlsplit(url).hostname or ""
    except ValueError:
        host = ""
    if not is_loopback(host):                                    # the plugin's guard listens on this machine only
        raise Unavailable("the plugin's guard file (guard.json) names an address that is not on this machine")
    return url


def guard_address(env) -> str:
    """NLIP_GUARD_URL; unset, the plugin's own guard (plugin_guard); outside the plugin, DEFAULT_URL."""
    base = (env.get("NLIP_GUARD_URL") or "").strip()
    if base:
        return base
    data = (env.get("CLAUDE_PLUGIN_DATA") or "").strip()
    return plugin_guard(data) if data else DEFAULT_URL


def settings(env) -> dict:
    base = guard_address(env)
    try:
        url = urllib.parse.urlsplit(base)
        host = url.hostname
        url.port                                                     # raises ValueError for a port that is not one
    except ValueError:
        raise Unavailable("NLIP_GUARD_URL is not an address")
    if url.scheme not in ("http", "https") or not host:
        raise Unavailable("NLIP_GUARD_URL is not an http or https address")
    if url.username or url.password or url.query or url.fragment:
        raise Unavailable("NLIP_GUARD_URL must be an address only: no user name, password or query")
    token, token_file = (env.get("NLIP_GUARD_TOKEN") or "").strip(), (env.get("NLIP_GUARD_TOKEN_FILE") or "").strip()
    if token and token_file:
        raise Unavailable("NLIP_GUARD_TOKEN and NLIP_GUARD_TOKEN_FILE are both set: which one?")
    if token_file:
        token = read_token(token_file)
    if token and any(c.isspace() for c in token):
        raise Unavailable("the access token has spaces in it")
    loopback = is_loopback(host)
    if token and url.scheme != "https" and not loopback:
        raise Unavailable(f"not sending an access token over plain http to {clean(host, 80)}: use https")
    ca_file = (env.get("NLIP_GUARD_CA_FILE") or "").strip()
    try:
        tls = ssl.create_default_context(cafile=ca_file or None) if url.scheme == "https" else None
    except (OSError, ssl.SSLError):
        raise Unavailable("the certificate authority file (NLIP_GUARD_CA_FILE) cannot be read")
    try:
        wait = float((env.get("NLIP_GUARD_HOOK_TIMEOUT") or "").strip() or DEFAULT_WAIT)
    except ValueError:
        wait = 0.0
    if not 1 <= wait <= MAX_WAIT:                                   # a Claude Code before 2.1.295 runs the command when it stops waiting
        raise Unavailable(f"NLIP_GUARD_HOOK_TIMEOUT is not a number of seconds between 1 and {MAX_WAIT} (Claude Code is told to "
                          f"wait {SETTINGS_TIMEOUT} for the hook, and the hook must answer first)")
    warn = (env.get("NLIP_GUARD_HOOK_WARN") or "ask").strip().lower()
    if warn not in ("ask", "deny"):
        raise Unavailable('NLIP_GUARD_HOOK_WARN is neither "ask" nor "deny"')
    return {"url": base.rstrip("/") + "/nlip/", "shown_url": f"{url.scheme}://{url.netloc}", "token": token or None, "tls": tls,
            "loopback": loopback, "wait": wait, "warn": warn, "has_ca": bool(ca_file)}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """The guard does not redirect, and an access token must not follow a redirect to another host: urllib would send it."""

    def redirect_request(self, *args, **kwargs):
        return None


def describe_failure(err) -> str:
    """A short reason for a person.  The hints for the status codes are those of nlip_clients.describe_failure."""
    if isinstance(err, urllib.error.HTTPError):
        hint = {401: ": the guard wants an access token (NLIP_GUARD_TOKEN) or did not accept this one",
                403: ": the guard does not answer this caller (it has no access tokens and answers local callers only)",
                413: ": the message was too large",
                429: ": the guard is limiting how often this caller may ask; try again in a moment"}.get(err.code, "")
        return f"HTTP {err.code}{hint}"
    seen, e = set(), err
    while e is not None and id(e) not in seen:
        seen.add(id(e))
        if isinstance(e, ssl.SSLCertVerificationError):
            return "the guard's certificate is not trusted (NLIP_GUARD_CA_FILE)"
        if isinstance(e, ssl.SSLError):
            return "the TLS handshake with the guard failed (is NLIP_GUARD_URL https, and does the guard serve TLS?)"
        if isinstance(e, ConnectionRefusedError):
            return "connection refused: is the guard running?"
        if isinstance(e, (TimeoutError, socket.timeout)):
            return "no answer in time"
        reason = getattr(e, "reason", None)
        e = e.__cause__ or e.__context__ or (reason if isinstance(reason, BaseException) else None)
    return type(err).__name__


def post(cfg: dict, command: str, wait: float):
    """The guard's answer to a text message that holds the command, as the JSON it is.  Raises Unavailable."""
    body = json.dumps({"format": "text", "subformat": "english", "content": command}).encode("utf-8")
    headers = {"Content-Type": "application/json", "Accept": "application/json", "User-Agent": "nlip-depsguard-claude-code-hook"}
    if cfg["token"]:
        headers["Authorization"] = "Bearer " + cfg["token"]
    handlers = [_NoRedirect()]
    if cfg["loopback"]:
        handlers.append(urllib.request.ProxyHandler({}))             # a guard on this machine is not reached through a proxy
    if cfg["tls"] is not None:
        handlers.append(urllib.request.HTTPSHandler(context=cfg["tls"]))
    opener = urllib.request.build_opener(*handlers)
    box = {}

    def work():
        try:
            with opener.open(urllib.request.Request(cfg["url"], data=body, headers=headers, method="POST"), timeout=wait) as r:
                box["data"] = r.read(MAX_REPLY + 1)
        except BaseException as e:                                  # reported by the thread that asked
            box["error"] = e

    thread = threading.Thread(target=work, daemon=True)
    thread.start()
    thread.join(wait)                                               # the socket timeout is per read: this one is for the whole
    if thread.is_alive():
        raise Unavailable(f"no answer within {wait:g} s")
    error = box.get("error")
    if error is not None:
        if isinstance(error, urllib.error.HTTPError) and error.code == 413:
            raise TooLarge("the command is larger than the guard reads")
        raise Unavailable(describe_failure(error))
    data = box.get("data", b"")
    if len(data) > MAX_REPLY:
        raise Unavailable("the answer of the guard is too large")
    try:
        return json.loads(data.decode("utf-8"))
    except ValueError:
        raise Unavailable("the answer of the guard is not JSON")


def json_parts(message, label_) -> list:
    """The JSON parts with an exact label: the sub-messages in order, then the message itself (as nlip_clients.json_parts)."""
    def mine(m):
        return (isinstance(m, dict) and str(m.get("format")).lower() == "structured" and str(m.get("subformat")).lower() == "json"
                and str(m.get("label") or "").lower() == label_)
    subs = message.get("submessages") if isinstance(message, dict) and isinstance(message.get("submessages"), list) else []
    found = [s.get("content") for s in subs if mine(s)]
    if mine(message):
        found.append(message.get("content"))
    return found


def read_verdict(answer) -> dict:
    """The verdict of the guard's answer, checked.  Anything that is not one is Unavailable, never an allow."""
    parts = json_parts(answer, "verdict")
    body = parts[0] if parts else None
    if not isinstance(body, dict):
        raise Unavailable("the guard's answer has no verdict in it")
    verdicts = body.get("verdicts")
    if body.get("decision") not in RANK or not isinstance(body.get("applicable"), bool) or not isinstance(verdicts, list):
        raise Unavailable("the verdict of the guard is not in a form this hook knows")
    if any(not isinstance(v, dict) or v.get("decision") not in RANK for v in verdicts):
        raise Unavailable("a verdict of the guard is not in a form this hook knows")
    if not verdicts and (body["applicable"] or body["decision"] != "allow"):
        raise Unavailable("the guard answered without naming a package")
    return body


# ---- the answer for Claude Code ---------------------------------------------------------------------------------------------

# Where a question reaches a person.  Claude Code tells a hook the session's permission mode (field permission_mode).  Its hooks
# reference (https://code.claude.com/docs/en/hooks, read on 10 November 2026) names six values: default (the mode labelled Manual,
# which Claude Code also accepts as "manual"), acceptEdits, plan, auto, dontAsk and bypassPermissions.  In default and acceptEdits a
# shell command that a hook answers "ask" is put to the person, and in auto mode too ("auto mode still shows you those prompts",
# permission-modes page).  dontAsk denies whatever would ask.  bypassPermissions skips the prompts, except for a list that does not
# name a hook's "ask" (permission-modes page, "Actions no mode auto-approves"); in plan mode, in an interactive session where
# bypassPermissions is available, a shell command runs "without prompting" too, and the hook cannot see whether it is available.  In
# those three modes, and in a mode this hook does not know, a warning is refused with its reasons instead of asked about, so that it
# never passes because nobody saw the question.  When the input names no mode (an older Claude Code), NLIP_GUARD_HOOK_WARN decides.
ASKING_MODES = ("default", "manual", "acceptEdits", "auto")


def where_nobody_is_asked(event):
    """The permission mode of the tool call, for a person, if a question may not reach anyone there; None if it does or is not said."""
    mode = event.get("permission_mode") if isinstance(event, dict) else None
    if mode is None or mode in ASKING_MODES:
        return None
    if mode in ("bypassPermissions", "dontAsk", "plan"):
        return f"{mode} mode"
    named = clean(mode, 40) if isinstance(mode, str) else ""
    return "a permission mode this hook does not know" + (f" ({named})" if named else "")


def a_question(text: str, warn: str, nobody_asked_in, refused: str) -> Outcome:
    """Ask the person, unless the setting says to refuse, or the permission mode (nobody_asked_in, from where_nobody_is_asked) may not
    let the question reach anyone.  refused: what the setting's refusal adds to the text."""
    if warn == "ask" and nobody_asked_in is None:
        return ask_the_person(text)
    if warn == "ask":
        return refuse(text + f"\nNothing was installed: Claude Code is in {nobody_asked_in}, where a question may never reach a person, "
                             "so this hook refuses a warning instead of asking.  A person must approve this install outside that mode.  "
                             "Tell the user and ask.")
    return refuse(text + refused)


# Added to a refusal in the plugin, for the person: how the guard comes back.
PLUGIN_HINT = ("\nFor the user: the plugin starts its guard when a Claude Code session starts or resumes, and /nlip-depsguard:stats "
               "shows the guard's state.")


def unreachable(command: str, why: str, hint: str = "") -> Outcome:
    why = clean(why, 200)
    if looks_like_install(command):
        return refuse(f"nlip-depsguard could not check this command ({why}), so it was not run and nothing was installed.\n"
                      "The guard fails closed: when it cannot be asked, an install does not run.  Tell the user.  Do not start, "
                      "change or get around the guard yourself." + hint)
    return say(f"nlip-depsguard is not checking commands at the moment ({why}); this one does not look like an install.")


def outcome_of(body: dict, warn: str, nobody_asked_in=None) -> Outcome:
    """What a verdict becomes.  nobody_asked_in: where_nobody_is_asked of the tool call."""
    verdicts = body["verdicts"]
    if not verdicts:                                                  # read_verdict lets only "nothing to vet: allow" through
        return NOTHING
    worst = max([body["decision"]] + [v["decision"] for v in verdicts], key=RANK.__getitem__)    # a verdict is not softened by the total
    if worst == "block":
        return refuse("nlip-depsguard blocked this command; nothing was installed.\n" + listing(verdicts, ("block", "warn")) + "\n"
                      "Do not get around the check (another installer, a URL, a local file or a copy of the package).  Choose "
                      "another package or version, or tell the user what was found and ask.")
    if worst == "warn":
        return a_question("nlip-depsguard: this install needs a decision.\n" + listing(verdicts, ("warn",)), warn, nobody_asked_in,
                          "\nNothing was installed: this setup does not let a warning through.  Tell the user and ask.")
    names = []
    for v in verdicts[:SHOWN_VERDICTS]:
        size = v.get("closure_size")
        names.append(label(v) + (f" ({size} packages checked)" if isinstance(size, int) and not isinstance(size, bool) else ""))
    more = f"; and {len(verdicts) - SHOWN_VERDICTS} more" if len(verdicts) > SHOWN_VERDICTS else ""
    return say("nlip-depsguard: allowed " + "; ".join(names) + more)


def kind_of(body: dict, outcome: Outcome) -> str:
    """What happened to a command that the guard answered, in the words of the session's counts (KINDS)."""
    verdicts = body["verdicts"]
    if not verdicts:
        return "no-install"
    worst = max([body["decision"]] + [v["decision"] for v in verdicts], key=RANK.__getitem__)
    if worst == "block":
        return "blocked"
    if worst == "warn":
        return "asked" if outcome.code == 0 else "refused-warning"
    return "allowed"


def _noted(note, kind: str, outcome: Outcome, verdicts=()) -> Outcome:
    if note is not None:
        note.update(kind=kind, verdicts=list(verdicts))
    return outcome


def decide(event, ask=None, env=None, note=None) -> Outcome:
    """What to tell Claude Code about one tool call.  ask(settings, command, wait) -> the guard's answer, or raises Unavailable.
    note: a dict that is given "kind" (one of KINDS) and "verdicts" for the session's counts; a call that is not a shell command
    leaves it empty."""
    env = os.environ if env is None else env
    ask = post if ask is None else ask
    if not isinstance(event, dict):
        return _noted(note, "unreadable", refuse("nlip-depsguard: the tool call could not be read, so the command was not run."))
    if event.get("tool_name") not in SHELL_TOOLS:
        return NOTHING
    tool_input = event.get("tool_input")
    command = tool_input.get("command") if isinstance(tool_input, dict) else None
    if event.get("tool_name") == "Monitor" and isinstance(tool_input, dict) and "command" not in tool_input:
        return NOTHING                                                # Monitor with a WebSocket (ws) and no command runs nothing here
    if not isinstance(command, str):
        return _noted(note, "unreadable", refuse("nlip-depsguard: the command line could not be read from the tool call, so it was not run."))
    hint = PLUGIN_HINT if (env.get("CLAUDE_PLUGIN_DATA") or "").strip() and not (env.get("NLIP_GUARD_URL") or "").strip() else ""
    try:
        cfg = settings(env)
    except Unavailable as e:
        outcome = unreachable(command, str(e), hint)
        return _noted(note, "unchecked-refused" if outcome.code else "unchecked-passed", outcome)
    try:
        body = read_verdict(ask(cfg, command, cfg["wait"]))
    except TooLarge as e:                                            # too large to be read is one more install form that cannot be vetted
        if not looks_like_install(command):
            return _noted(note, "unchecked-passed",
                          say(f"nlip-depsguard did not check this command ({clean(e, 200)}); it does not look like an install."))
        outcome = a_question(f"nlip-depsguard: {clean(e, 200)}, so an install in it was not looked at.", cfg["warn"],
                             where_nobody_is_asked(event), "  Nothing was installed.")
        return _noted(note, "unchecked-refused" if outcome.code else "unchecked-asked", outcome)
    except Unavailable as e:
        outcome = unreachable(command, str(e), hint)
        return _noted(note, "unchecked-refused" if outcome.code else "unchecked-passed", outcome)
    outcome = outcome_of(body, cfg["warn"], where_nobody_is_asked(event))
    return _noted(note, kind_of(body, outcome), outcome, body["verdicts"])


# ---- the session's counts ---------------------------------------------------------------------------------------------------

# One line per shell command in <data folder>/sessions/<session id>.jsonl: what the hook did with the command (its kind) and the
# packages that the guard named, never the command itself.  session.py reads the lines for the line after each response and for
# /nlip-depsguard:stats.  The data folder is the plugin's (CLAUDE_PLUGIN_DATA), else $XDG_STATE_HOME/nlip-depsguard, else
# ~/.local/state/nlip-depsguard.  NLIP_GUARD_STATS=off writes nothing.  A line is added after the answer is printed, and an error
# in adding it is ignored, so the counts never change what Claude Code is told.
STATS_VERSION = 1
KINDS = ("no-install", "allowed", "asked", "refused-warning", "blocked",          # the guard answered
         "unchecked-passed", "unchecked-asked", "unchecked-refused",               # the guard could not be asked, or not about all of it
         "unreadable", "failed")                                                   # the tool call could not be read; the hook failed


def data_folder(env):
    data = (env.get("CLAUDE_PLUGIN_DATA") or "").strip()
    if data:
        return data
    state = (env.get("XDG_STATE_HOME") or "").strip()
    if state:
        return os.path.join(state, "nlip-depsguard")
    home = (env.get("HOME") or "").strip()
    return os.path.join(home, ".local", "state", "nlip-depsguard") if home else None


def session_file(env, event):
    """Where this session's lines go, or None: counts are off, or there is no data folder or no session id to name the file by."""
    if (env.get("NLIP_GUARD_STATS") or "").strip().lower() == "off":
        return None
    sid = event.get("session_id") if isinstance(event, dict) else None
    name = re.sub(r"[^A-Za-z0-9_.-]", "_", sid)[:128] if isinstance(sid, str) else ""
    folder = data_folder(env)
    if not folder or not name.strip("."):
        return None
    return os.path.join(folder, "sessions", name + ".jsonl")


# A verdict can quote a URL of the command, in its package and its reasons, and a URL can hold a user name and password
# (pip install --index-url https://user:password@host/simple x).  What looks like a credential is taken out of every string of a
# verdict before its line is made, and so before anything is shortened.  The patterns are those of the guard's audit log
# (depsguard/auditlog.py), and the filter is best effort, as there.
_AUTH_HEADER = re.compile(r"(?i)\b(authorization\s*[:=]\s*)\S+(?:\s+\S+)?")
_BEARER = re.compile(r"(?i)\b(bearer\s+)(?=[A-Za-z0-9._~+/=-]*\d)[A-Za-z0-9._~+/=-]{16,}")
_USERINFO = re.compile(r"(?<=://)[^/\s@]+@")
_SECRET_PARAM = re.compile(r"(?i)((?:^|[?&;\s])[\w.-]*(?:token|secret|password|passwd|pwd|apikey|api_key|api-key|auth|signature|sig|key)=)[^&\s#]+")
_TOKEN_FORMS = re.compile(r"\b(?:pypi-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}"
                          r"|npm_[A-Za-z0-9]{30,}|xox[abprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16})\b")


def redacted(obj):
    """A copy of obj in which no string holds what looks like a credential."""
    if isinstance(obj, str):
        s = _AUTH_HEADER.sub(r"\1***", obj)
        s = _BEARER.sub(r"\1***", s)
        s = _USERINFO.sub("***@", s)
        s = _SECRET_PARAM.sub(r"\1***", s)
        return _TOKEN_FORMS.sub("***", s)
    if isinstance(obj, dict):
        return {k: redacted(x) for k, x in obj.items()}
    if isinstance(obj, list):
        return [redacted(x) for x in obj]
    return obj


def stats_line(event: dict, note: dict) -> dict:
    """The line for one command.  A package that was not allowed keeps the first reason, and the popular name it looks like."""
    verdicts = note.get("verdicts") or []
    rows = []
    for v in (redacted(x) for x in verdicts[:SHOWN_VERDICTS]):
        row = {"package": label(v), "decision": v["decision"]}
        if v["decision"] != "allow":
            reasons = [x for x in (v.get("reasons") if isinstance(v.get("reasons"), list) else []) if isinstance(x, str)]
            row["reason"] = clean(reasons[0], 200) if reasons else "no reason was given"
            look = v.get("lookalike")
            if isinstance(look, dict) and isinstance(look.get("of"), str) and look["of"].strip():
                row["looks_like"] = clean(look["of"], 80)
        rows.append(row)
    line = {"v": STATS_VERSION, "time": int(time.time()), "tool": clean(event.get("tool_name"), 20), "kind": note["kind"],
            "packages": rows}
    if len(verdicts) > len(rows):
        line["more_packages"] = len(verdicts) - len(rows)
    return line


def record(env, event, note) -> None:
    """Add the line for one command to the session's file (mode 600, in a folder of mode 700).  Never raises."""
    try:
        path = session_file(env, event)
        if path is None or note.get("kind") not in KINDS:
            return
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        data = (json.dumps(stats_line(event, note), ensure_ascii=True, separators=(",", ":")) + "\n").encode("ascii")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, data)                                       # one write: lines of hooks that run at once do not mix
        finally:
            os.close(fd)
    except Exception:
        pass


# ---- the command line -------------------------------------------------------------------------------------------------------

def write(stream, text: str) -> None:
    try:
        stream.buffer.write(text.encode("utf-8", "replace"))
    except AttributeError:
        stream.write(text)
    stream.flush()


def check(env, out) -> int:
    """Does the setup work?  One message with no install in it: it needs the guard, the token and the certificate, not the registry."""
    try:
        cfg = settings(env)
        body = read_verdict(post(cfg, "echo nlip-depsguard check", cfg["wait"]))
        if body["applicable"]:
            raise Unavailable("the guard found an install in a command that has none")
    except Unavailable as e:
        write(out, f"not working: {clean(e, 300)}\n")
        return 1
    authority = "given" if cfg["has_ca"] else "the system's"
    warning = ("asks the person.  In bypassPermissions, dontAsk or plan mode it is refused, because a question may never reach a person "
               "there" if cfg["warn"] == "ask" else "is refused")
    write(out, f'ok: the guard at {cfg["shown_url"]} answered.  Access token: {"yes" if cfg["token"] else "none"}.  '
               f'Certificate authority: {authority}.  A warning {warning}.\n')
    return 0


def main(argv=None, stdin=None, stdout=None, stderr=None, env=None) -> int:
    argv = sys.argv[1:] if argv is None else list(argv)
    env = os.environ if env is None else env
    out, err = stdout or sys.stdout, stderr or sys.stderr
    if argv:
        if argv == ["--check"]:
            return check(env, out)
        write(err if argv not in (["-h"], ["--help"]) else out,
              __doc__.split("This file is a copy of")[0].strip() + "\n\nusage: hook.py [--check]\n")
        return 0 if argv in (["-h"], ["--help"]) else 1
    event, note = None, {}
    try:
        raw = (stdin if stdin is not None else sys.stdin.buffer).read(MAX_INPUT + 1)
        if len(raw) > MAX_INPUT:
            raise ValueError("input too large")
        event = json.loads(raw.decode("utf-8"))
        if isinstance(event, dict) and event.get("hook_event_name") not in (None, "PreToolUse"):
            write(err, f'nlip-depsguard: this hook is for PreToolUse, and was called for {clean(event.get("hook_event_name"), 40)}\n')
            return 1          # a failure, which Claude Code shows; the entry's `|| exit 2` in hooks/hooks.json turns it into exit 2
                              # (on a PostToolUse event, Claude Code gives the reason to the model), and "onFailure" decides for a bare script
        outcome = decide(event, env=env, note=note)
    except BaseException as e:                                        # whatever it was: the command does not run
        outcome = refuse(f"nlip-depsguard: the hook failed ({type(e).__name__}), so the command was not run.")
        note = {"kind": "failed", "verdicts": []}
    if outcome.out is not None:
        write(out, json.dumps(outcome.out, ensure_ascii=True) + "\n")
    if outcome.err:
        write(err, outcome.err + "\n")
    record(env, event, note)                                         # after the answer, and it never raises
    return outcome.code


if __name__ == "__main__":
    sys.exit(main())
