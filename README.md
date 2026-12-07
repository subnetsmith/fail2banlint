# fail2banlint

[![tests](https://github.com/subnetsmith/fail2banlint/actions/workflows/ci.yml/badge.svg)](https://github.com/subnetsmith/fail2banlint/actions/workflows/ci.yml)

Reads your fail2ban `jail.local` and flags settings that quietly turn a jail off, stop it starting, or let attackers through.

```
$ java -jar fail2banlint.jar jail.local
    9  HIGH    hash-comment     '#' is not a comment after a value in fail2ban, so 'enabled' reads as false; use ';' or put the comment on its own line
   14  MEDIUM  typo-key         'maxretries' is not a fail2ban option; did you mean 'maxretry'? It is ignored as written
```

## Install

```
curl -LO https://github.com/subnetsmith/fail2banlint/releases/latest/download/fail2banlint.jar
```

Run it with `java -jar fail2banlint.jar` (Java 17 or newer). No other dependencies.

## Use

Check a jail file. The sample is in `sample/jail.local` and uses made-up addresses.

```
$ java -jar fail2banlint.jar jail.local
    3  MEDIUM  ignoreip-bad     '192.168.1.*' is not a valid address or CIDR range, so fail2ban treats it as a host name and it never matches
    3  HIGH    ignoreip-wide    '198.51.0.0/12' covers 1,048,576 addresses; every address in it can guess passwords forever
    4  MEDIUM  bantime-short    a ban of 60s barely slows a password-guessing script; use 10m or more, or turn on bantime.increment
    6  MEDIUM  slow-guessing    maxretry 6 in findtime 60s lets a slow attacker make 7200 tries a day and never be banned; lower maxretry or raise findtime
    9  HIGH    hash-comment     '#' is not a comment after a value in fail2ban, so 'enabled' reads as false; use ';' or put the comment on its own line
   14  MEDIUM  typo-key         'maxretries' is not a fail2ban option; did you mean 'maxretry'? It is ignored as written
   15  HIGH    bad-value        '10mins' is not a time fail2ban understands (try 600, 10m, 1h, 1d); the jail will not start

7 findings: 3 high, 4 medium, 0 low
```

The first column is the line number. Exit code 1 means something was found. A clean file gives exit code 0:

```
$ java -jar fail2banlint.jar good.local

0 findings: 0 high, 0 medium, 0 low
```

Give several files in the order fail2ban reads them, so `[DEFAULT]` values carry over the same way. Lines then show the file name:

```
$ java -jar fail2banlint.jar jail.conf jail.local | head -2
jail.local:3  MEDIUM  ignoreip-bad     '192.168.1.*' is not a valid address or CIDR range, so fail2ban treats it as a host name and it never matches
jail.local:3  HIGH    ignoreip-wide    '198.51.0.0/12' covers 1,048,576 addresses; every address in it can guess passwords forever
```

Read from a pipe with `-`:

```
$ printf '[sshd]\nenabled = true\nenabled = false\n' | java -jar fail2banlint.jar -
    3  HIGH    duplicate        'enabled' is already set in [sshd] on line 2; fail2ban refuses to load this file

1 findings: 1 high, 0 medium, 0 low
```

## What it checks

| Rule | Why it matters |
|------|----------------|
| `hash-comment` | Only `;` starts a comment after a value. `enabled = true # ssh` reads as false, so the jail is off. |
| `duplicate` | A section or key set twice in one file makes fail2ban refuse the whole file. |
| `syntax` | A line that is not `[section]` or `key = value`. |
| `bad-value` | A time like `10mins`, a non-number `maxretry`, or a yes/no word fail2ban does not know. |
| `typo-key` | `maxretries`, `ban_time`, `bantime_increment`: fail2ban ignores them and uses the default. |
| `ignoreip-bad` | `192.168.1.*` or `/33` is not an address, so fail2ban looks it up as a host name and it never matches. |
| `ignoreip-wide` | A public range bigger than /16 (or /32 for IPv6) can never be banned. |
| `slow-guessing` | With `maxretry 6` and `findtime 1m`, 5 tries a minute is never banned: 7200 a day. Flagged over 1000. |
| `bantime-short` | A ban under 5 minutes barely slows a script. |
| `default-enabled` | `enabled = true` in `[DEFAULT]` turns on every jail in jail.conf, and fail2ban stops on the first one with no log. |

## Why it's useful

Most of these mistakes give no error. fail2ban starts, the jail looks set up, and nothing gets banned.
`fail2ban-client -t` does not catch a `#` comment, a typo key or a weak `findtime`. This does, in a second.

## How it works

- It reads the file the way Python's ConfigParser does for fail2ban: `[sections]`, `key = value` or `key: value`, indented continuation lines, keys lowercased, only `;` as an inline comment.
- Times are parsed with the same unit words as fail2ban's `MyTime.str2seconds` (`m` is minutes, `mo` is months), and yes/no values with its `_as_bool` list.
- `ignoreip` entries are split on spaces and commas like fail2ban does, then checked as strict IPv4/IPv6 addresses or CIDR ranges. It never makes a DNS lookup.
- The slow-guessing number is `(maxretry - 1) * 86400 / findtime`: the most tries a day that stay one under the limit in every window. Jails that are off are skipped.
- Typo keys are found by edit distance to the options fail2ban's jail reader knows. Your own `%(name)s` helper keys are left alone unless they are one or two letters off a real option.

## Limits

- It reads jail files only, not `filter.d` or `action.d`, and it does not test `failregex` against logs.
- It does not follow `[INCLUDES]`. Pass the files yourself, in order.
- Values built from `%(name)s` or `<tag>` are not checked, because fail2ban fills them in later.
- It does not check that `logpath` files exist or that the jail's port matches your service.

Build from source with `sh build.sh` (runs the tests, then makes `fail2banlint.jar`).
