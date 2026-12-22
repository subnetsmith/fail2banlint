# fail2banlint

[![tests](https://github.com/subnetsmith/fail2banlint/actions/workflows/ci.yml/badge.svg)](https://github.com/subnetsmith/fail2banlint/actions/workflows/ci.yml)

Finds the lines in your fail2ban `jail.local` that quietly turn a jail off, stop fail2ban starting, or let attackers through.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/demo-dark.svg">
  <img alt="Terminal: fail2banlint on sample/jail.local, with its real output: a bad and a too wide ignoreip entry, a 60 second ban, limits a slow attacker can stay under, a # comment that turns the sshd jail off, a misspelled option and a bad time, each with the fix" src="docs/demo-light.svg">
</picture>

Every finding ends with the fix: the line to write instead, or what to change.

## Install

```
curl -LO https://github.com/subnetsmith/fail2banlint/releases/latest/download/fail2banlint.jar
```

It needs Java 17 or newer and nothing else.

## Use

On the server. With nothing after it, it looks in `/etc/fail2ban`, then `/config/fail2ban` and `/data` (Docker images), then the current folder. It changes nothing:

```
java -jar fail2banlint.jar
```

No Java on the server? Copy the folder and check the copy:

```
scp -r user@server:/etc/fail2ban .
java -jar fail2banlint.jar fail2ban
```

One file works too. This sample is set up well:

```
$ java -jar fail2banlint.jar sample/good.local
read 1 file(s): sample/good.local
0 finding(s): 0 high, 0 medium, 0 low
```

`-` reads from a pipe:

```
$ printf '[sshd]\nenabled = true\nenabled = false\n' | java -jar fail2banlint.jar -
-
    3  HIGH    'enabled' is already set in [sshd] on line 2; fail2ban will not start with this file [duplicate]
               fix: delete line 2 or line 3

read 1 file(s): -
1 finding(s): 1 high, 0 medium, 0 low
```

`--json` prints the same for scripts. Exit code is 0 when nothing is found, 1 when something is, 2 on an error. Colour is used only on a terminal, and never when `NO_COLOR` is set.

## What it checks

| Rule | Why it matters |
|------|----------------|
| `hash-comment` | Only `;` starts a comment after a value. `enabled = true # ssh` reads as false, so the jail is off. |
| `no-filter` | A jail with no matching filter is skipped. Old guides say `[ssh]`; the name is `[sshd]` now. |
| `no-action` | An empty `action` means attackers are found and never banned. |
| `default-enabled` | `enabled = true` in `[DEFAULT]` turns on every jail in jail.conf, and fail2ban stops on the first one with no log. |
| `duplicate`, `syntax` | A section or key set twice in one file, or a line that is not `key = value`, stops fail2ban starting. |
| `percent` | A bare `%`, as in `datepattern = %Y`, stops fail2ban starting. It must be `%%Y`. |
| `bad-value` | A time like `10mins`, a `maxretry` that is not a number, or a yes/no word fail2ban does not know. |
| `ignoreip-wide` | A public range bigger than /16 (or /32 for IPv6) can never be banned. |
| `ignoreip-bad` | `192.168.1.*` never matches, `/33` covers one address, and a mask like `255.0.255.0` stops fail2ban starting. |
| `slow-guessing` | With `maxretry 6` and `findtime 1m`, 5 tries a minute is never banned: 7200 a day. Flagged over 2000 (the stock settings allow 576). |
| `bantime-short` | A ban under 5 minutes barely slows a script, unless `bantime.increment` is on. |
| `typo-key` | `maxretries`, `ban_time`, `bantime_increment`: fail2ban ignores them and uses the default. |
| `wrong-file` | `loglevel`, `dbpurgeage` and similar only work in `fail2ban.local`. |
| `jail-off`, `nothing-on` | A jail you gave settings but never switched on, or no jail on at all. Only when it reads the whole folder. |

## Why it's useful

Many of these mistakes give no error: fail2ban runs, the jail looks set up, and nothing gets banned.
`fail2ban-client -t` says "configuration test is successful" for a `#` after `enabled = true`, and for `bantime = 10mins`, which then stops fail2ban at the next restart.

## How it works

- It reads the files in fail2ban's order (`jail.conf`, `jail.d/*.conf`, `jail.local`, `jail.d/*.local`). A later file wins, so a value that is replaced later is not reported.
- It splits lines the way Python's ConfigParser does for fail2ban: `=` or `:`, deeper-indented lines continue a value, only ` ;` is an inline comment.
- Times follow fail2ban's own rules (`m` is minutes, `mo` is months). Sums like `24*60*60` are valid there, so they are here.
- The slow-guessing number is `(maxretry - 1) * 86400 / findtime`: the most tries a day that stay one under the limit. Jails that limit request floods or scanners are left out.
- `ignoreip` entries are checked as addresses and ranges. It never makes a DNS lookup or any other connection.
- `test/real-fail2ban.sh` starts the real fail2ban with each kind of mistake and checks that it fails, or keeps running, the way the messages say. It runs on every push.

## Limits

- It reads jail files only, not `filter.d` or `action.d`, and does not test `failregex` against logs. `fail2ban-regex` does that.
- It does not follow `[INCLUDES]`. Files named there are not read.
- Values built from `%(name)s` or `<tag>` are not checked, because fail2ban fills them in later.
- It does not check that `logpath` files exist, or that the jail's `port` is the one your service uses. If SSH listens on 2222, the jail needs `port = 2222`.
- With single files it cannot see what other files switch on, so `jail-off` and `nothing-on` need the folder.

Build from source with `sh build.sh` (runs the tests, then makes `fail2banlint.jar`).
