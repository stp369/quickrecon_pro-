# quickrecon_pro

A single-file Bash recon script that wraps **nmap**, **ffuf**, **gobuster**,
and `dig` into one selectable, parallelized workflow: port scan → web
target/hostname discovery → directory / extension / vhost / subdomain /
DNS / parameter fuzzing → a deduplicated summary (`results.json` + a
live-tail of findings as they're found).

> ## ⚠️ Legal / scope warning
> This tool is for **authorized security testing only** — machines you own,
> or have **explicit written permission** to test (lab boxes, CTF/HTB-style
> targets, an engagement you're scoped for). Running directory/DNS/vhost
> brute-force and port sweeps against systems you don't have permission to
> test may be illegal in your jurisdiction. You are responsible for how you
> use this script.

## What it does

1. **Port scan** — a fast top-1000 `nmap -sC -sV` pass, then (unless
   skipped) a full 1–65535 sweep for anything outside the top 1000, then a
   detailed `-sC -sV` pass on every open port found.
2. **Web target + hostname discovery** — detects HTTP(S) services from the
   scan, tries to resolve the box's real hostname (redirect headers,
   `Location:` header, page body patterns like `*.htb`/`*.local`/`*.thm`),
   and adds `IP   hostname` to `/etc/hosts` automatically when run as root.
3. **Smart prep** — probes each web target for wildcard/soft-404 responses
   (so junk results get filtered automatically) and auto-detects likely
   file extensions (PHP/ASP.NET/JSP/etc.) from response headers/body.
4. **Enumeration modules** (pick any combination — see below).
5. **Parameter discovery** on interesting pages found during enumeration
   (login/search/contact-style endpoints get priority).
6. **Summary** — a deduplicated, filtered report printed to the terminal
   and written as `results.json`, plus an option to save the whole run
   (`nmap/`, `ffuf_*.json`, `live/*.log`, `results.json`) to a timestamped
   folder.

Everything that can run in parallel does — jobs stream live results to the
terminal (`[+] tag  Status: 200 ...`) instead of making you wait for each
tool to finish before you see anything.

## Modules

Pass any combination to `-m` as names, numbers, `all`, or `default`:

| id          | tool     | what it does                                                   |
|-------------|----------|------------------------------------------------------------------|
| `ffuf_dir`  | ffuf     | directory enumeration                                           |
| `ffuf_ext`  | ffuf     | file-extension enumeration (auto-detected extensions)           |
| `ffuf_vhost`| ffuf     | vhost enumeration via `Host:` header fuzzing                    |
| `ffuf_sub`  | ffuf     | HTTP-based subdomain enumeration (needs name resolution)        |
| `ffuf_get`  | ffuf     | GET parameter discovery                                         |
| `ffuf_post` | ffuf     | POST parameter discovery                                        |
| `ffuf_rec`  | ffuf     | recursive directory enumeration                                 |
| `gb_dir`    | gobuster | directory enumeration                                           |
| `gb_ext`    | gobuster | file-extension enumeration (auto-detected extensions)           |
| `gb_dns`    | gobuster | **real** DNS subdomain enumeration                               |
| `gb_vhost`  | gobuster | vhost enumeration                                               |
| `gb_rec`    | gobuster | recursive directories (script-driven loop)                      |
| `gb_s3`     | gobuster | S3 bucket enumeration — **public cloud, only in-scope names**   |
| `gb_gcs`    | gobuster | GCS bucket enumeration — **public cloud, only in-scope names**  |
| `dns_brute` | dig      | real A-record DNS brute-force, parallel, auto `/etc/hosts`      |

- `default` = `ffuf_dir, ffuf_ext, ffuf_vhost, gb_dir`
- `all` = everything above **except** `gb_s3` / `gb_gcs` (those hit public
  cloud infra — opt in explicitly and only within your authorized scope)

`dns_brute` resolves `WORD.domain` → IP with `dig` (parallel, `THREADS`-wide)
against the target's own DNS service if port 53 is open, else the system
resolver. Every hostname it resolves is added to `/etc/hosts` automatically
(root) or printed as a ready `sudo tee -a /etc/hosts` command.

## Requirements

System tools (see `requirements.txt`): `nmap`, `ffuf`, `gobuster`, `curl`,
`dig` (`dnsutils`/`bind-utils`), `python3` (standard library only — no pip
packages needed). Wordlists are picked from common locations, e.g.
[SecLists](https://github.com/danielmiessler/SecLists) under
`/usr/share/seclists/Discovery/...`, or `dirb`'s bundled lists.

## Usage

```bash
./quickrecon_pro_v2.sh [options] [TARGET_IP]
```

| Flag      | Meaning                                                                 |
|-----------|--------------------------------------------------------------------------|
| `-m LIST` | modules: comma list of ids, numbers, `all`, or `default`                |
| `-d DOM`  | domain/hostname for vhost / subdomain / dns modules                     |
| `-a`      | auto mode — no interactive menus, best available wordlists, `default` modules if `-m` not given |
| `-f`      | fast mode — skips the full 65535-port sweep, drops `--version-all`, raises thread/parallel-job counts, shortens timeouts/retries (see below) |
| `-h`      | help                                                                     |

**All flags must come before the target IP** (standard `getopts` behavior —
anything after the IP is ignored).

### Examples

```bash
# Fully hands-off, fast, default modules
sudo ./quickrecon_pro_v2.sh -f -a -m default 10.129.227.227

# Same, but with a known hostname for vhost/subdomain/dns modules
sudo ./quickrecon_pro_v2.sh -f -a -m default -d example.htb 10.129.227.227

# Everything (except S3/GCS), interactive wordlist menus
./quickrecon_pro_v2.sh -m all -d example.htb 10.129.227.227

# Just real DNS brute-force
sudo ./quickrecon_pro_v2.sh -a -m dns_brute -d example.htb 10.129.227.227
```

## Fast mode (`-f`)

The single biggest time cost in a normal run is the full 1–65535 port
sweep. `-f` skips it by default and tunes a few other knobs — any of these
you set yourself via environment variable wins over the fast-mode default:

| Setting         | Normal default | Fast mode (`-f`) |
|-----------------|----------------|-------------------|
| `FULL_SCAN`     | `1` (on)       | `0` (skip the 65535-port sweep) |
| `THREADS`       | `80`           | `150`             |
| `VHOST_THREADS` | `40`           | `80`              |
| `TIMEOUT`       | `8`            | `5`               |
| `VHOST_TIMEOUT` | `10`           | `6`               |
| `RETRIES`       | `2`            | `1`               |
| `REC_DEPTH`     | `2`            | `1`               |
| `MAXJOBS`       | `4`            | `8`               |
| nmap timing     | `-T4`          | `-T5`             |
| `--version-all` | on             | off               |

Want full port coverage *and* the other speedups? Override just that one
knob: `FULL_SCAN=1 ./quickrecon_pro_v2.sh -f -a -m default TARGET_IP`.

## Environment variable tuning

```
THREADS=80  RATE=0 (req/s, 0=off)  TIMEOUT=8  RETRIES=2  MAXJOBS=4
MC=200,204,301,302,307,401,403   FC=   FS=   FW=   FL=
VHOST_THREADS=40  VHOST_TIMEOUT=10
FULL_SCAN=1  FOLLOW=0  REC_DEPTH=2  EXT_LIST=php,txt
DIR_WL=  DNS_WL=  PARAM_WL=  BUCKET_WL=   (set any of these to skip its wordlist menu)
PARAM_PATH=/login.php   DNS_RESOLVER=ip:53
```

## Output

- Live terminal output as jobs complete (`[+] tag  Status: 200  [Size: 1234]`)
- Final `== Summary ==` with sections: Directories/files, VHosts,
  Subdomains (HTTP), Subdomains (DNS), Subdomains (DNS brute-force,
  resolved), Parameters, Buckets
- `results.json` with the same data, machine-readable
- Prompts at the end to save the run to `recon_<ip>_<timestamp>/`
  (otherwise everything is discarded when the script exits)

## stp369 ##
