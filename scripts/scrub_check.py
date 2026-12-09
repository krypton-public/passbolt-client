#!/usr/bin/env python3
"""
public-ai-skills scrub gate.

This repo contains no secrets, keys, passwords, domains, IP addresses or other
private identifiers. This script enforces that. Run it before every commit
(enable .githooks/pre-commit to have git run it for you):

    python3 scripts/scrub_check.py            # check the whole repo
    python3 scripts/scrub_check.py some/dir  # check that path
    python3 scripts/scrub_check.py a b        # check each path given
    python3 scripts/scrub_check.py --list    # show the rules and exit

It exits 1 and prints file:line:rule:match for every finding. By default it
checks every file in the git working tree (tracked files plus new files that
are not git-ignored); in a directory that is not a git checkout it falls back
to walking the whole tree.

What it looks for, in every text file:
  hostname        any DNS name that is not on the public allowlist below.
                  Examples must use reserved documentation names such as
                  example.com (RFC 2606). In code and in code examples, a
                  dotted name counts as a hostname only when it follows a
                  URL scheme, "www." or "@", because in code "a.b.c" is
                  usually attribute access. Write hosts in examples as full
                  URLs so that they are checked.
  ipv4            any IPv4 address outside the documentation ranges
                  192.0.2.x, 198.51.100.x, 203.0.113.x (RFC 5737) and the
                  loopback address 127.0.0.1.
  uuid            any UUID except the Passbolt resource-type constant, which is
                  the same on every Passbolt installation.
  long-hex        any run of 32 or more hex characters (fingerprints, hashes).
  pgp-block       an OpenPGP armored block.
  email           any email address outside example.com/.net/.org.
  base32          any run of 16+ base32 characters (TOTP seeds and the like).
  literal-secret  a password/passphrase/secret/token/key assignment with a
                  literal-looking value, in prose (not in code or examples
                  marked as code).
  local           your own extra patterns, see "Local patterns".

  A DNS name whose final label looks like a file extension (py, sh, md, io and
  the like) can be mistaken for a file name and skipped.

Limits, stated plainly: a pattern scan cannot know what a name, a person, a
project or a place looks like. Put those in your local patterns file and also
have another person read the files before publishing.

Public allowlist (hosts that are fine to mention because they are upstream
project homes, not private infrastructure):
  example.com/.net/.org and their subdomains, the ".example" TLD, and
  localhost.test (reserved documentation names)
  github.com, api.github.com, raw.githubusercontent.com (release downloads)
  nginx.ingress.kubernetes.io (public ingress annotation)
  passbolt.com, www.passbolt.com (upstream docs)
  hub.docker.com (image registry)
  pypi.org, python.org (Python packages and docs)

Local patterns
  A local patterns file holds one Python regular expression per line, applied
  case-insensitively to each line. Lines starting with "#" are comments. Put in
  it the names, hosts and other words that would identify you: your own names,
  your domains, your server names, your organisation. The file lives OUTSIDE
  the repo so that it never becomes a leak itself:
      ~/.config/hermes-passbolt/scrub-local-patterns.txt
  or point HERMES_PASSBOLT_SCRUB_PATTERNS at any file. chmod 600 it: it names
  what must stay private, and the gate warns when others can read it.
"""

import argparse
import os
import re
import subprocess
import sys

# Hostnames that are public upstream project homes. Anything else is a finding.
ALLOWED_HOSTS = {
    "github.com", "api.github.com", "raw.githubusercontent.com",
    "passbolt.com", "www.passbolt.com",
    "hub.docker.com",
    "pypi.org", "python.org",
    "nginx.ingress.kubernetes.io",
    "localhost.test",
    "example.com", "example.net", "example.org",
}
ALLOWED_HOST_SUFFIXES = (".example.com", ".example.net", ".example.org",
                         ".example", ".github.com", ".passbolt.com", ".kubernetes.io")
ALLOWED_EMAIL_SUFFIXES = ("@example.com", "@example.net", "@example.org",
                          "@localhost.test")
# Same on every Passbolt install: "password and description (v5)".
ALLOWED_UUIDS = {"dd1f723d-0d1e-513f-8218-4055dc0530d0"}
DOC_IP_PREFIXES = ("192.0.2.", "198.51.100.", "203.0.113.", "127.0.0.1")

# In code, a dotted name is usually attribute access on an object, not a DNS
# name, so in code (program source and code blocks) only a name with an
# unambiguous host context is treated as a hostname: a URL, "www.", or "@".
CODE_HOST_CONTEXT = re.compile(
    r"(?://|www\.|@)((?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,})(?![\w-])",
    re.IGNORECASE)

# File extensions: dotted names that end in one of these are files, not hosts.
EXTENSIONS = (
    "md", "txt", "py", "sh", "json", "yml", "yaml", "toml", "ini", "cfg",
    "conf", "example", "env", "asc", "gpg", "pem", "crt", "key", "p12",
    "html", "css", "js", "sql", "gz", "tar", "zip", "png", "jpg", "pdf",
    "deb", "rpm", "log", "bak", "orig", "tmp", "cache", "lock", "tgz", "xz",
    "bz2", "7z", "csv", "xml", "iso", "img", "service", "timer", "socket",
    "desktop", "sample", "dist", "patched",
)

BINARY_EXTENSIONS = {".png", ".jpg", ".jpeg", ".gif", ".pdf", ".gz", ".zip",
                     ".tar", ".deb", ".rpm", ".p12", ".ico", ".woff"}
CODE_EXTENSIONS = {".py", ".sh"}  # literal-secret rule is not applied to code


def _file_token_re():
    ext = "|".join(sorted(EXTENSIONS, key=len, reverse=True))
    return re.compile(r"\b[\w-]+(?:\.[\w-]+)*\.(?:%s)\b(?!\.[\w-])" % ext,
                      re.IGNORECASE)


# A host written where only a host can be: right after "://" or "@", with at
# least two dots (so a form upload written "@name.png" is not taken for one).
POSITIONED_HOST = re.compile(
    r"(://|@)((?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.[a-z]{2,})"
    r"(?![\w-])", re.IGNORECASE)
FILE_TOKEN = _file_token_re()

RULES = [
    # Hostname: dotted labels are matched case-insensitively, but the final
    # label must be lowercase — "App.fullBaseUrl" (a config path) is not a
    # DNS name, and real hostnames are written lowercase in practice.
    ("hostname", re.compile(
        r"(?<![\w.@-])(?i:(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+)(?-i:[a-z]{2,})(?![\w-])")),
    ("ipv4", re.compile(r"(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?![\w.])")),
    ("uuid", re.compile(
        r"(?<![\w])[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?![\w])",
        re.IGNORECASE)),
    ("long-hex", re.compile(r"(?<![\w])[0-9a-f]{32,}(?![\w])", re.IGNORECASE)),
    ("pgp-block", re.compile(r"-----BEGIN (?:PGP|OPENPGP)")),
    ("email", re.compile(r"[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}")),
    ("base32", re.compile(r"(?<![A-Z0-9])[A-Z2-7]{16,}(?![A-Z0-9])")),
]

SECRET_WORDS = (r"pass(?:word|wd|phrase)|secret|token|api[_ -]?key|"
                 r"private[_ -]?key|cred(?:ential)?s?")
LITERAL_SECRET = re.compile(
    r"(?i)(?<![a-z])(?:" + SECRET_WORDS + r")[\w -]*\s*[:=]\s*[\"']?(?P<value>[^\s\"'>$<{]+)")


def _is_text_file(path):
    ext = os.path.splitext(path)[1].lower()
    if ext in BINARY_EXTENSIONS:
        return False
    try:
        with open(path, "rb") as fh:
            chunk = fh.read(8192)
    except OSError:
        return False
    return b"\x00" not in chunk


def _hostname_ok(host):
    host = host.lower().rstrip(".")
    if host in ALLOWED_HOSTS:
        return True
    return any(host.endswith(s) for s in ALLOWED_HOST_SUFFIXES)


def _ip_ok(ip):
    return ip.startswith(DOC_IP_PREFIXES)


def _email_ok(addr):
    # Exact reserved domain or any subdomain of it (the host rules already
    # allowed subdomains; emails now follow the same rule).
    a = addr.lower()
    if "@" not in a:
        return False
    domain = a.rsplit("@", 1)[1]
    return any(domain == s.lstrip("@") or domain.endswith("." + s.lstrip("@"))
               for s in ALLOWED_EMAIL_SUFFIXES)


def _literal_secret_hit(value):
    """A literal-looking secret: has a digit and a letter, or is 16+ chars."""
    if not value or value.lower() in ("password", "passphrase", "secret", "token"):
        return False
    if value.startswith(("/", "~", "./", "../")):
        return False  # a file path, not a secret value
    has_digit = any(c.isdigit() for c in value)
    has_alpha = any(c.isalpha() for c in value)
    return (has_digit and has_alpha) or len(value) >= 16


def load_local_patterns(path):
    patterns = []
    if not path or not os.path.isfile(path):
        return patterns
    if os.stat(path).st_mode & 0o077:
        print("warning: the local patterns file is readable by other users; "
              "run: chmod 600 %s" % path, file=sys.stderr)
    with open(path, encoding="utf-8", errors="replace") as fh:
        for n, line in enumerate(fh, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                patterns.append((n, re.compile(line, re.IGNORECASE)))
            except re.error as exc:
                print("warning: local pattern line %d is not a valid regex: %s" % (n, exc),
                      file=sys.stderr)
    return patterns


def local_patterns_path():
    return (os.environ.get("HERMES_PASSBOLT_SCRUB_PATTERNS")
            or os.path.expanduser("~/.config/hermes-passbolt/scrub-local-patterns.txt"))


def is_code_file(path):
    """Program source: Python/shell files, plus extension-less files that start
    with a shebang (git hooks and the like)."""
    ext = os.path.splitext(path)[1].lower()
    if ext in CODE_EXTENSIONS:
        return True
    try:
        with open(path, "rb") as fh:
            return fh.read(2) == b"#!"
    except OSError:
        return False


FENCE_RE = re.compile(r"^\s*(```|~~~)")
INLINE_CODE_RE = re.compile(r"(`+)(.+?)\1")


def _check_segment(segment, code, findings):
    """Apply the rules to one piece of text."""
    # File names and paths are not hostnames: blank them out first. A host
    # that sits where only a host can (after "://" or "@") must not disappear
    # with them when its last label looks like a file ending (".sh"): such
    # hosts are read before and after blanking.
    hosts_before = {m.group(2) for m in POSITIONED_HOST.finditer(segment)}
    scrubbed = FILE_TOKEN.sub(lambda m: " " * len(m.group(0)), segment)
    hosts_after = {m.group(2) for m in POSITIONED_HOST.finditer(scrubbed)}
    for rule, rx in RULES:
        use_context = rule == "hostname" and code
        for m in (CODE_HOST_CONTEXT.finditer(scrubbed) if use_context
                  else rx.finditer(scrubbed)):
            token = m.group(1) if use_context else m.group(0)
            if rule == "hostname" and _hostname_ok(token):
                continue
            if rule == "ipv4" and _ip_ok(token):
                continue
            if rule == "uuid" and token.lower() in ALLOWED_UUIDS:
                continue
            if rule == "email" and _email_ok(token):
                continue
            findings.append((rule, token))
    for host in sorted(hosts_before - hosts_after):
        if not _hostname_ok(host):
            findings.append(("hostname", host))
    if not code:
        for m in LITERAL_SECRET.finditer(scrubbed):
            if _literal_secret_hit(m.group("value")):
                findings.append(("literal-secret", m.group(0).strip()))


def check_line(line, code):
    """Check one line.

    `code` is True for program source and for lines inside a fenced code
    block. In prose (Markdown), text between backticks is code too, so a
    dotted name there needs a host context to count as a hostname, and the
    literal-secret rule leaves it alone.
    """
    findings = []
    if code or "`" not in line:
        _check_segment(line, code, findings)
    else:
        pos = 0
        for m in INLINE_CODE_RE.finditer(line):
            _check_segment(line[pos:m.start()], False, findings)
            _check_segment(m.group(2), True, findings)
            pos = m.end()
        _check_segment(line[pos:], False, findings)
    for n, rx in LOCAL_PATTERNS:
        m = rx.search(line)
        if m:
            findings.append(("local#%d" % n, m.group(0)))
    return findings


def list_paths(paths):
    if paths:
        for p in paths:
            if os.path.isdir(p):
                for root, dirs, files in os.walk(p):
                    dirs[:] = [d for d in dirs if d not in (".git", "__pycache__")]
                    for f in files:
                        yield os.path.join(root, f)
            else:
                yield p
        return
    try:
        out = subprocess.run(["git", "ls-files", "-co", "--exclude-standard"],
                            capture_output=True, text=True, check=True).stdout
        names = out.splitlines()
        if names:
            for name in names:
                yield name
            return
        # git listed nothing: this folder sits inside a bigger repository that
        # ignores it (an installed skill under a home directory that is itself
        # a git checkout). An empty listing is not a clean result: walk instead.
    except (OSError, subprocess.CalledProcessError):
        pass
    for root, dirs, files in os.walk("."):
        dirs[:] = [d for d in dirs if d not in (".git", "__pycache__")]
        for f in files:
            yield os.path.join(root, f)


def main(argv=None):
    global LOCAL_PATTERNS
    ap = argparse.ArgumentParser(description="Scrub a tree for secrets and "
                                                "private identifiers.",
                                 epilog=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="*", help="files or directories (default: whole repo)")
    ap.add_argument("--list", action="store_true", help="show the rules and exit")
    args = ap.parse_args(argv)

    if args.list:
        print("rules:", ", ".join(r for r, _ in RULES) + ", literal-secret, local")
        print("allowlisted hosts:", ", ".join(sorted(ALLOWED_HOSTS)))
        print("local patterns file:", local_patterns_path())
        return 0

    LOCAL_PATTERNS = load_local_patterns(local_patterns_path())

    seen, findings, scanned = set(), [], 0
    for path in list_paths(args.paths):
        if path in seen or not os.path.isfile(path):
            continue
        seen.add(path)
        if not _is_text_file(path):
            continue
        scanned += 1
        is_code = is_code_file(path)
        in_fence, fence_marker = False, ""
        with open(path, encoding="utf-8", errors="replace") as fh:
            for lineno, line in enumerate(fh, 1):
                line = line.rstrip("\n")
                m = FENCE_RE.match(line)
                if m:
                    if not in_fence:
                        in_fence, fence_marker = True, m.group(1)[0]
                    elif m.group(1)[0] == fence_marker:
                        in_fence = False
                for rule, token in check_line(line, is_code or in_fence):
                    findings.append("%s:%d:%s: %s" % (path, lineno, rule, token))

    if findings:
        print("SCRUB FAILED: %d finding(s) in %d file(s) scanned" % (len(findings), scanned))
        for f in findings:
            print("  " + f)
        print("Remove or replace every finding, then run again.")
        return 1
    print("SCRUB CLEAN: %d file(s) scanned, 0 findings" % scanned)
    return 0


if __name__ == "__main__":
    sys.exit(main())
