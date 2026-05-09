# Magnetar Monthly Usage - 2026-04

This sample was generated from the local daemon database `/var/lib/magnetar/magnetar.db` during review and formatted as a Markdown report with grouped endpoint detail. Long tables (group fanouts, the full domain list, the full IP list) are trimmed for readability — the actual generator emits every row.

## Monthly Summary

| Metric                               |                    Value |
| ------------------------------------ | -----------------------: |
| Report Period                        | 2026-04-01 to 2026-04-30 |
| Total Downloaded (Attributed)        |                   6.5 GB |
| Total Downloaded (incl. IP Fallback) |                  13.2 GB |
| Total Uploaded (Attributed)          |                 395.3 MB |
| Total Uploaded (incl. IP Fallback)   |                 606.8 MB |
| Total Traffic                        |                  13.9 GB |
| Average Daily Download               |                 441.6 MB |
| Average Daily Upload                 |                  20.2 MB |
| Average Daily Traffic                |                 461.9 MB |
| Active Domain Groups                 |                       83 |
| Hidden IP Fallback Rows              |                      507 |
| Last Observed Traffic                |      2026-04-09 18:11:08 |

## Top Download

| Rank | Endpoint                 | Downloaded | Share | Sources |
| ---: | ------------------------ | ---------: | ----: | ------- |
|    1 | video.twimg.com          |     4.2 GB | 31.6% | tls_sni |
|    2 | 103.126.116.12:443       |     1.2 GB |  8.8% | raw_ip  |
|    3 | 2001:4488:f500:1d::c:443 |   795.3 MB |  6.0% | raw_ip  |
|    4 | 2404:6800:400f:3::7:443  |   716.1 MB |  5.4% | raw_ip  |
|    5 | 2001:4488:f500:13::d:443 |   620.7 MB |  4.7% | raw_ip  |

## Top Upload

| Rank | Endpoint           | Uploaded | Share | Sources           |
| ---: | ------------------ | -------: | ----: | ----------------- |
|    1 | 103.126.116.12:443 | 123.1 MB | 20.3% | raw_ip            |
|    2 | x.com              | 116.7 MB | 19.2% | tls_sni           |
|    3 | api.anthropic.com  |  74.6 MB | 12.3% | tls_sni,dns_cache |
|    4 | video.twimg.com    |  33.7 MB |  5.6% | tls_sni           |
|    5 | chatgpt.com        |  32.1 MB |  5.3% | tls_sni,dns_cache |

## Attribution Summary

| Source    | Rows | Downloaded | Uploaded | Notes                                               |
| --------- | ---: | ---------: | -------: | --------------------------------------------------- |
| raw_ip    |  507 |     6.7 GB | 211.6 MB | Fallback rows without domain attribution.           |
| tls_sni   |  274 |     6.5 GB | 377.1 MB | Primary attribution for HTTPS traffic.              |
| dns_cache |   44 |    20.1 MB |  15.8 MB | Best-effort enrichment from observed DNS responses. |
| http_host |    7 |    27.0 MB |   2.3 MB | Clear HTTP host header observed.                    |

## Watchlist Summary

_No watchlist matches._

## Usage Notes

- `twimg.com` is the largest domain group with 4.6 GB total traffic.
- `103.126.116.12:443` is the largest upload contributor with 123.1 MB uploaded.
- `Top Download` and `Top Upload` highlight dominant endpoints without opening the grouped detail.
- DNS-derived attribution is observability metadata, not cryptographic proof of origin.

## Grouped Traffic Detail

### twimg.com

| Row                | Sources | Downloaded | Uploaded |    Total | Last Seen           |
| ------------------ | ------- | ---------: | -------: | -------: | ------------------- |
| Group: twimg.com   | Group   |     4.5 GB |  40.8 MB |   4.6 GB | 2026-04-09 15:37:43 |
| ├─ video.twimg.com | tls_sni |     4.2 GB |  33.7 MB |   4.2 GB | 2026-04-09 15:32:57 |
| ├─ pbs.twimg.com   | tls_sni |   240.4 MB |   4.8 MB | 245.2 MB | 2026-04-09 15:37:31 |
| └─ abs.twimg.com   | tls_sni |    87.6 MB |   2.3 MB |  89.9 MB | 2026-04-09 15:37:43 |

### claude.ai

| Row                    | Sources   | Downloaded | Uploaded |    Total | Last Seen           |
| ---------------------- | --------- | ---------: | -------: | -------: | ------------------- |
| Group: claude.ai       | Group     |   480.2 MB |   4.8 MB | 485.0 MB | 2026-04-09 18:10:54 |
| ├─ downloads.claude.ai | tls_sni   |   477.9 MB |   4.1 MB | 482.0 MB | 2026-04-09 18:10:54 |
| ├─ claude.ai           | tls_sni   |     2.3 MB | 707.4 KB |   3.0 MB | 2026-04-09 08:53:28 |
| └─ downloads.claude.ai | dns_cache |    10.0 KB |   4.8 KB |  14.8 KB | 2026-04-09 18:09:23 |

### x.com

| Row          | Sources | Downloaded | Uploaded |    Total | Last Seen           |
| ------------ | ------- | ---------: | -------: | -------: | ------------------- |
| Group: x.com | Group   |    20.4 MB | 120.3 MB | 140.7 MB | 2026-04-09 15:39:19 |
| ├─ x.com     | tls_sni |    17.3 MB | 116.7 MB | 134.0 MB | 2026-04-09 15:37:45 |
| └─ api.x.com | tls_sni |     3.1 MB |   3.6 MB |   6.7 MB | 2026-04-09 15:39:19 |

### chatgpt.com

| Row                | Sources   | Downloaded | Uploaded |    Total | Last Seen           |
| ------------------ | --------- | ---------: | -------: | -------: | ------------------- |
| Group: chatgpt.com | Group     |    93.4 MB |  40.5 MB | 133.9 MB | 2026-04-09 10:25:51 |
| ├─ chatgpt.com     | tls_sni   |    92.9 MB |  32.1 MB | 125.0 MB | 2026-04-09 10:25:51 |
| ├─ ab.chatgpt.com  | tls_sni   |   529.1 KB |   8.4 MB |   8.9 MB | 2026-04-09 10:20:31 |
| ├─ chatgpt.com     | dns_cache |      300 B |   1.8 KB |   2.1 KB | 2026-04-09 10:06:04 |
| └─ ab.chatgpt.com  | dns_cache |       60 B |    200 B |    260 B | 2026-04-07 22:03:01 |

### anthropic.com

| Row                           | Sources   | Downloaded | Uploaded |   Total | Last Seen           |
| ----------------------------- | --------- | ---------: | -------: | ------: | ------------------- |
| Group: anthropic.com          | Group     |    13.1 MB |  74.8 MB | 87.8 MB | 2026-04-09 18:11:08 |
| ├─ api.anthropic.com          | tls_sni   |     6.7 MB |  67.0 MB | 73.7 MB | 2026-04-09 18:11:08 |
| ├─ api.anthropic.com          | dns_cache |   323.6 KB |   7.6 MB |  7.9 MB | 2026-04-09 18:09:23 |
| ├─ assets-proxy.anthropic.com | tls_sni   |     6.0 MB | 145.3 KB |  6.1 MB | 2026-04-09 08:19:34 |
| ├─ mcp-proxy.anthropic.com    | tls_sni   |    55.7 KB |  26.3 KB | 82.0 KB | 2026-04-09 15:31:26 |
| └─ mcp-proxy.anthropic.com    | dns_cache |      864 B |   1.6 KB |  2.4 KB | 2026-04-09 15:31:26 |

### spotify.com

| Row                                    | Sources   | Downloaded | Uploaded |    Total | Last Seen           |
| -------------------------------------- | --------- | ---------: | -------: | -------: | ------------------- |
| Group: spotify.com                     | Group     |     9.1 MB |   8.3 MB |  17.3 MB | 2026-04-09 18:11:07 |
| ├─ edge-web-gew4.dual-gslb.spotify.com | dns_cache |     3.3 MB |   2.4 MB |   5.7 MB | 2026-04-09 18:02:09 |
| ├─ edge-web.dual-gslb.spotify.com      | dns_cache |     2.3 MB |   3.1 MB |   5.4 MB | 2026-04-09 18:11:07 |
| ├─ gew4-spclient.spotify.com           | tls_sni   |     1.8 MB | 757.9 KB |   2.6 MB | 2026-04-09 18:10:53 |
| ├─ spclient.wg.spotify.com             | tls_sni   |   571.6 KB |   1.2 MB |   1.8 MB | 2026-04-09 18:11:07 |
| └─ gew4-dealer.g2.spotify.com          | tls_sni   |   474.6 KB | 426.2 KB | 900.8 KB | 2026-04-09 18:10:59 |

### 103.126.116.12

| Row                   | Sources | Downloaded | Uploaded |    Total | Last Seen           |
| --------------------- | ------- | ---------: | -------: | -------: | ------------------- |
| Group: 103.126.116.12 | Group   |     1.2 GB | 123.6 MB |   1.3 GB | 2026-04-09 17:09:01 |
| ├─ :443               | raw_ip  |     1.2 GB | 123.1 MB |   1.3 GB | 2026-04-09 17:09:01 |
| └─ 103.126.116.12     | raw_ip  |        0 B | 515.7 KB | 515.7 KB | 2026-04-09 17:09:01 |

## Domains

| Endpoint                        | Downloaded | Uploaded |    Total | Last Seen           | Sources           |
| ------------------------------- | ---------: | -------: | -------: | ------------------- | ----------------- |
| video.twimg.com                 |     4.2 GB |  33.7 MB |   4.2 GB | 2026-04-09 15:32:57 | tls_sni           |
| downloads.claude.ai             |   477.9 MB |   4.1 MB | 482.0 MB | 2026-04-09 18:10:54 | tls_sni,dns_cache |
| pbs.twimg.com                   |   240.4 MB |   4.8 MB | 245.2 MB | 2026-04-09 15:37:31 | tls_sni           |
| instagram.fsub8-1.fna.fbcdn.net |   137.7 MB |   5.2 MB | 142.9 MB | 2026-04-08 20:28:07 | tls_sni           |
| instagram.fsub8-2.fna.fbcdn.net |   133.5 MB |   5.0 MB | 138.6 MB | 2026-04-08 20:13:11 | tls_sni           |
| x.com                           |    17.3 MB | 116.7 MB | 134.0 MB | 2026-04-09 15:37:45 | tls_sni           |
| registry.npmjs.org              |   125.8 MB |   1.6 MB | 127.5 MB | 2026-04-09 11:58:46 | dns_cache,tls_sni |
| chatgpt.com                     |    92.9 MB |  32.1 MB | 125.0 MB | 2026-04-09 10:25:51 | tls_sni,dns_cache |
| static.whatsapp.net             |    99.1 MB |   1.2 MB | 100.3 MB | 2026-04-09 08:28:13 | tls_sni           |
| api.anthropic.com               |     7.0 MB |  74.6 MB |  81.6 MB | 2026-04-09 18:11:08 | tls_sni,dns_cache |

## IP Addresses

| Endpoint                   | Downloaded | Uploaded |    Total | Last Seen           | Sources |
| -------------------------- | ---------: | -------: | -------: | ------------------- | ------- |
| 103.126.116.12:443         |     1.2 GB | 123.1 MB |   1.3 GB | 2026-04-09 17:09:01 | raw_ip  |
| 2001:4488:f500:1d::c:443   |   795.3 MB |   4.6 MB | 799.9 MB | 2026-04-09 15:23:18 | raw_ip  |
| 2404:6800:400f:3::7:443    |   716.1 MB |   3.5 MB | 719.6 MB | 2026-04-08 20:23:07 | raw_ip  |
| 2001:4488:f500:13::d:443   |   620.7 MB |   5.0 MB | 625.7 MB | 2026-04-09 15:21:47 | raw_ip  |
| 2001:4488:f516:50a2::c:443 |   602.8 MB |  10.4 MB | 613.2 MB | 2026-04-08 20:49:04 | raw_ip  |
| 2001:4488:f516:50a1::e:443 |   602.1 MB |   3.6 MB | 605.7 MB | 2026-04-09 18:05:13 | raw_ip  |
| 2001:4488:f500:1d::d:443   |   315.6 MB |   5.8 MB | 321.5 MB | 2026-04-08 22:27:52 | raw_ip  |
| 2001:4488:f500:13::e:443   |   275.8 MB |   3.4 MB | 279.2 MB | 2026-04-09 15:35:49 | raw_ip  |
| 2404:6800:4003:25::6:443   |   243.1 MB |   1.2 MB | 244.4 MB | 2026-04-08 20:12:02 | raw_ip  |
| 2001:4488:f516:50a2::d:443 |   220.4 MB |   4.1 MB | 224.5 MB | 2026-04-09 17:54:27 | raw_ip  |
