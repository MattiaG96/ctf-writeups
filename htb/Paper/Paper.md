# HTB: Paper write-up

- **OS:** Linux
- **Difficulty:** Easy
- **Flags:** user `[REDACTED-USER-FLAG]` · root `[REDACTED-ROOT-FLAG]`

---

Paper hides a second vhost behind the default CentOS page. That vhost, `office.paper`, runs WordPress 5.2.3, a version that leaks draft posts without authentication (CVE-2019-17671). One draft points to a secret Rocket.Chat registration link. On the chat there is a bot, `recyclops`, that reads files on the server, and it hands over an `.env` with a password that also works for the user `dwight` over SSH. From there, a vulnerable polkit (CVE-2021-3560) gives root.

Flags are redacted as `[REDACTED-...]`.

---

## Recon

### Port scan

I scanned all ports with naabu and found three: 22, 80 and 443. Then service and version detection with nmap.

```
PORT    STATE SERVICE  VERSION
22/tcp  open  ssh      OpenSSH 8.0 (protocol 2.0)
80/tcp  open  http     Apache httpd 2.4.37 ((centos) OpenSSL/1.1.1k mod_fcgid/2.3.9)
|_http-title: HTTP Server Test Page powered by CentOS
443/tcp open  ssl/http Apache httpd 2.4.37 ((centos) OpenSSL/1.1.1k mod_fcgid/2.3.9)
|_http-title: HTTP Server Test Page powered by CentOS
```

Both 80 and 443 serve the default CentOS test page. Nuclei against the IP found nothing I could use, so the test page is not the real site.

### Finding the vhost

I proxied the site through Burp and looked at the raw response headers. One of them stood out:

```
X-Backend-Server: office.paper
```

The server is routing by hostname, so there is a virtual host I am not hitting by IP. I added it to `/etc/hosts`:

```
10.129.25.237   office.paper
```

Browsing to `http://office.paper` loads a blog instead of the test page.

### WordPress

The blog is WordPress 5.2.3. Nuclei against it came back empty, so I ran wpscan. It flagged several issues, and the one that mattered was CVE-2019-17671.

---

## Foothold

### CVE-2019-17671: reading drafts

WordPress before 5.2.3 leaks private and draft posts to anonymous users. Adding `?static=1` to the URL changes how WordPress builds the query, and the page returns content that should not be public.

```
http://office.paper/?static=1
```

Among the drafts there is a conversation between staff. It mentions a private registration link for a chat server:

```
http://chat.office.paper/register/8qozr226AhkCHZdyY
```

I added `chat.office.paper` to `/etc/hosts` as well.

### Rocket.Chat and the recyclops bot

The registration link is valid, so I created an account on the chat, which runs Rocket.Chat. Inside there is a bot a colleague set up, `recyclops`. Talking to it, I found it can list and read files on the server.

I used that to walk the filesystem and pulled the `.env` of the hubot integration. It holds a user and password:

```
recyclops:Queenofblad3s!23
```

The same recon turned up the account of the person who set up the bot: `dwight`.

### dwight over SSH

The password from the `.env` works for `dwight` over SSH.

```bash
ssh dwight@office.paper
# Queenofblad3s!23
```

The user flag is in the home folder.

```
user.txt -> [REDACTED-USER-FLAG]
```

---

## Privilege escalation

### dwight -> root (CVE-2021-3560, polkit)

linpeas pointed at polkit. I confirmed the version was vulnerable:

```bash
rpm -qa polkit
```

CVE-2021-3560 is an authentication bypass in polkit. By racing a `dbus-send` call for `CreateUser` and killing it at the right moment, polkit treats the request as privileged and creates a local user with sudo rights.

I used [this PoC](https://github.com/secnigma/CVE-2021-3560-Polkit-Privilege-Esclation). The first runs failed, but passing a custom password made it work:

```bash
./poc.sh -p=1234
```

It creates the user. I switched to it and got root through sudo:

```bash
su <new-user>   # password 1234
sudo bash
```

That opens a root shell, and the flag is in `/root`.

```
root.txt -> [REDACTED-ROOT-FLAG]
```

---

## Attack chain

```
naabu / nmap             -> 22 (SSH), 80/443 (HTTP, CentOS test page)
Burp: X-Backend-Server   -> office.paper vhost -> WordPress 5.2.3
wpscan                    -> CVE-2019-17671
?static=1                 -> draft leaks chat.office.paper register link
Rocket.Chat recyclops bot -> reads .env -> recyclops:Queenofblad3s!23
ssh dwight                -> same password -> user.txt
CVE-2021-3560 (polkit)    -> root shell -> root.txt
```

Two things I take from this box. A header the app leaks, `X-Backend-Server`, was the whole reason I found the real site. And the user password never belonged to a person here, it sat in a config file that a chat bot was happy to read out loud.
