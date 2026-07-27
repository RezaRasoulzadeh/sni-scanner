# reality-sni-tester

A terminal UI tool for benchmarking candidate SNI (Server Name Indication) domains for use with Xray/V2Ray **Reality** (VLESS+Reality). Helps you find TLS1.3-capable domains with good, consistent handshake latency from your VPS.

## Why

Reality's camouflage depends on mimicking a real TLS handshake to a legitimate domain. A good SNI candidate needs to:

- Support **TLS 1.3**
- Support **x25519** key exchange
- Have low, stable handshake latency from your VPS's network path
- Ideally sit behind large, shared IP ranges (big CDN/cloud) rather than small, easily-cataloged domestic ranges, since that makes SNI/IP mismatch detection much harder for a censor

This tool automates testing a list of candidate domains against those criteria.

## How it works

For each domain in your list, it shells out to:

- `openssl s_client` — checks for TLS 1.3 and x25519 support
- `curl` — measures TCP connect time, TLS handshake time, and time-to-first-byte

Proxy environment variables (`http_proxy`, `https_proxy`, etc.) are stripped from both subprocess calls and `curl` is run with `--noproxy '*'`, so results always reflect the real, direct network path — regardless of any local proxy client running on the machine you run this from.

Results stream into a live table as each domain finishes testing.

## Build & run

```bash
cargo build --release
./target/release/reality-sni-tester sni_list.txt
```

If no path is given, it defaults to `sni_list.txt` in the current directory.

## Candidate list format

One domain per line in a plain text file. Lines starting with `#` are ignored.

```
# comment
www.samsung.com
www.cloudflare.com
```

## Controls

| Key | Action |
|---|---|
| `↑` / `↓` or `j` / `k` | Move selection up/down one row |
| `PageUp` / `PageDown` | Jump 10 rows |
| `Home` / `End` | Jump to first/last row |
| `s` | Sort by best result (TLS1.3-capable first, then lowest handshake time) — available once testing finishes |
| `q` / `Esc` | Quit |

## Reading the results

| Column | Meaning |
|---|---|
| `tls1.3` | Whether the domain negotiated TLS 1.3 |
| `x25519` | Whether x25519 was used in key exchange |
| `tcp ms` | TCP connect time |
| `tls ms` | TLS handshake time — the most relevant number for Reality |
| `ttfb ms` | Time to first byte — includes full page load behavior (redirects, WAF checks), so it's noisier than `tls ms` |
| `http` | HTTP status code — not meaningful for Reality; a 404/301/503 is fine as long as TLS handshake succeeded |

## Notes

- Run this **on the VPS**, not your local machine — the network path from the VPS is what Xray actually uses.
- A single run is a snapshot. CDN routing and censor throttling can vary by time of day; run it a few times before deciding on a domain.
- Domains that work well today can get specifically targeted later (this is what motivated building the tool in the first place) — re-test periodically.