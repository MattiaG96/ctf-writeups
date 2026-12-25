# HTB: Knife write-up

- **OS:** Linux
- **Difficulty:** Easy
- **Flags:** user `[REDACTED-USER-FLAG]` · root `[REDACTED-ROOT-FLAG]`

---

Knife is a short box with two steps. The web server runs PHP 8.1.0-dev, the build that shipped with a backdoor, and that gives a shell as `james`. From there, `james` can run `/usr/bin/knife` as root with sudo, and `knife exec` runs any Ruby code I pass to it.

Flags are redacted as `[REDACTED-...]`.

---

## Recon

### Port scan

I scanned all ports with naabu and found two open: 22 and 80. Then I ran service and version detection on them with nmap.

```
PORT   STATE SERVICE VERSION
22/tcp open  ssh     OpenSSH 8.2p1 Ubuntu 4ubuntu0.2 (Ubuntu Linux; protocol 2.0)
80/tcp open  http    Apache httpd 2.4.41 ((Ubuntu))
|_http-title:  Emergent Medical Idea
```

### Web: Nuclei

I ran Nuclei against the target.

| finding | severity | used |
|---|---|---|
| PHP 8.1.0-dev backdoor RCE (`php-zerodium-backdoor-rce`) | critical | yes |

The PHP backdoor was enough to get in, so I didn't check the other two.

---

## Foothold

### PHP 8.1.0-dev backdoor

In 2021 someone pushed a malicious commit to the PHP source repository. Builds that include it run whatever PHP code arrives in a `User-Agentt` header (with two `t`) that starts with `zerodium`.

I used [this PoC](https://github.com/fahmifj/php-8.1.0-dev-zerodium-rce) and got a shell as `james`. The user flag is in the home folder.

```
user.txt -> [REDACTED-USER-FLAG]
```

I then moved to an SSH session as `james` to work from a proper shell.

---

## Privilege escalation

### james -> root (knife)

Enumerating the user, I found that `james` can run `/usr/bin/knife` as root with sudo.

`knife` is the command line tool for Chef. Its `exec` subcommand runs Ruby code, and `-E` takes that code straight from the command line. Under sudo, the code runs as root, so one `exec` to `/bin/sh` is enough.

```bash
# on target, as james
sudo /usr/bin/knife exec -E 'exec "/bin/sh"'
```

That opens a root shell.

```
root.txt -> [REDACTED-ROOT-FLAG]
```

---

## Attack chain

```
naabu / nmap          -> 22 (SSH), 80 (HTTP)
nuclei                -> PHP 8.1.0-dev backdoor
User-Agentt: zerodium -> shell as james -> user.txt
sudo knife exec       -> root shell     -> root.txt
```

Two things I take from this box. A development build of PHP exposed on a web server was the whole way in. And a sudo rule on a tool that can run code, like `knife`, is the same as giving that user root.
