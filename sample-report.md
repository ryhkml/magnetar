# Magnetar Monthly Usage - 2026-05

This sample was generated from the local daemon database `/var/lib/magnetar/magnetar.db` during review and formatted as a Markdown report with grouped endpoint detail.

## Monthly Summary

| Metric                  |                    Value |
| ----------------------- | -----------------------: |
| Report Period           | 2026-05-01 to 2026-05-31 |
| Total Downloaded        |                   6.9 Gb |
| Total Uploaded          |                 400.1 Mb |
| Total Traffic           |                   7.3 Gb |
| Average Daily Download  |                 223.1 Mb |
| Average Daily Upload    |                  12.9 Mb |
| Average Daily Traffic   |                 236.0 Mb |
| Active Domain Groups    |                       35 |
| Hidden IP Fallback Rows |                       98 |
| Last Observed Traffic   |      2026-05-03 11:54:00 |

## Top Download

| Rank | Endpoint                 | Downloaded | Share | Sources           |
| ---: | ------------------------ | ---------: | ----: | ----------------- |
|    1 | video.twimg.com          |     3.3 Gb | 48.1% | tls_sni           |
|    2 | 2404:6800:4003:8::7:443  |     1.3 Gb | 19.1% | raw_ip            |
|    3 | 2404:6800:4003:23::7:443 |     1.1 Gb | 15.7% | raw_ip            |
|    4 | 2001:4488:f500:1d::d:443 |   412.2 Mb |  6.0% | raw_ip            |
|    5 | chatgpt.com              |   164.8 Mb |  2.4% | tls_sni,dns_cache |

## Top Upload

| Rank | Endpoint            | Uploaded | Share | Sources           |
| ---: | ------------------- | -------: | ----: | ----------------- |
|    1 | chatgpt.com         | 133.0 Mb | 33.2% | tls_sni,dns_cache |
|    2 | 162.159.140.229:443 |  61.8 Mb | 15.4% | raw_ip            |
|    3 | api.anthropic.com   |  44.5 Mb | 11.1% | dns_cache,tls_sni |
|    4 | x.com               |  40.1 Mb | 10.0% | tls_sni,dns_cache |
|    5 | video.twimg.com     |  25.7 Mb |  6.4% | tls_sni           |

## Attribution Summary

| Source    | Rows | Downloaded | Uploaded | Notes                                               |
| --------- | ---: | ---------: | -------: | --------------------------------------------------- |
| tls_sni   |   79 |     3.9 Gb | 273.7 Mb | Primary attribution for HTTPS traffic.              |
| raw_ip    |   98 |     3.0 Gb |  92.9 Mb | Fallback rows without domain attribution.           |
| dns_cache |   27 |    54.5 Mb |  33.4 Mb | Best-effort enrichment from observed DNS responses. |
| http_host |    3 |   239.8 kb | 125.6 kb | Clear HTTP host header observed.                    |

## Usage Notes

- `twimg.com` is the largest domain group with 3.5 Gb total traffic.
- `chatgpt.com` is the largest upload contributor with 133.0 Mb uploaded.
- `Top Download` and `Top Upload` highlight dominant endpoints without opening the grouped detail.
- DNS-derived attribution is observability metadata, not cryptographic proof of origin.

## Grouped Traffic Detail

### twimg.com

| Row                | Sources | Downloaded | Uploaded |    Total | Last Seen           |
| ------------------ | ------- | ---------: | -------: | -------: | ------------------- |
| Group: twimg.com   | Group   |     3.5 Gb |  29.8 Mb |   3.5 Gb | 2026-05-03 11:02:24 |
| ├─ video.twimg.com | tls_sni |     3.3 Gb |  25.7 Mb |   3.3 Gb | 2026-05-03 11:02:24 |
| ├─ pbs.twimg.com   | tls_sni |   142.3 Mb |   3.0 Mb | 145.3 Mb | 2026-05-03 11:02:24 |
| └─ abs.twimg.com   | tls_sni |    28.6 Mb |   1.1 Mb |  29.7 Mb | 2026-05-03 11:02:23 |

### spotifycdn.com

| Row                            | Sources | Downloaded | Uploaded |    Total | Last Seen           |
| ------------------------------ | ------- | ---------: | -------: | -------: | ------------------- |
| Group: spotifycdn.com          | Group   |   113.1 Mb |   1.3 Mb | 114.4 Mb | 2026-05-03 11:04:30 |
| ├─ audio-ak.spotifycdn.com     | tls_sni |   107.6 Mb |   1.1 Mb | 108.7 Mb | 2026-05-03 11:04:30 |
| ├─ image-cdn-fa.spotifycdn.com | tls_sni |     3.5 Mb | 107.9 kb |   3.6 Mb | 2026-05-03 10:21:08 |
| ├─ pickasso.spotifycdn.com     | tls_sni |     1.9 Mb |  62.7 kb |   2.0 Mb | 2026-05-03 10:09:21 |
| └─ open.spotifycdn.com         | tls_sni |    55.3 kb |  19.9 kb |  75.2 kb | 2026-05-03 10:09:21 |

### chatgpt.com

| Row                | Sources   | Downloaded | Uploaded |    Total | Last Seen           |
| ------------------ | --------- | ---------: | -------: | -------: | ------------------- |
| Group: chatgpt.com | Group     |   176.6 Mb | 157.0 Mb | 333.6 Mb | 2026-05-03 11:56:22 |
| ├─ chatgpt.com     | tls_sni   |   137.1 Mb | 122.3 Mb | 259.3 Mb | 2026-05-03 11:56:22 |
| ├─ chatgpt.com     | dns_cache |    38.3 Mb |  14.5 Mb |  52.8 Mb | 2026-05-03 11:10:04 |
| ├─ ab.chatgpt.com  | tls_sni   |     1.2 Mb |  20.3 Mb |  21.5 Mb | 2026-05-03 11:56:17 |
| └─ ab.chatgpt.com  | dns_cache |      640 b |   1.8 kb |   2.4 kb | 2026-05-03 11:04:02 |

### x.com

| Row          | Sources   | Downloaded | Uploaded |    Total | Last Seen           |
| ------------ | --------- | ---------: | -------: | -------: | ------------------- |
| Group: x.com | Group     |    12.9 Mb |  40.6 Mb |  53.5 Mb | 2026-05-03 11:04:52 |
| ├─ x.com     | tls_sni   |    10.0 Mb |  36.4 Mb |  46.4 Mb | 2026-05-03 10:31:44 |
| ├─ api.x.com | tls_sni   |     2.7 Mb |   3.7 Mb |   6.4 Mb | 2026-05-03 11:04:52 |
| └─ x.com     | dns_cache |   208.9 kb | 501.5 kb | 710.4 kb | 2026-05-03 11:04:52 |

### spotify.com

| Row                                    | Sources   | Downloaded | Uploaded |    Total | Last Seen           |
| -------------------------------------- | --------- | ---------: | -------: | -------: | ------------------- |
| Group: spotify.com                     | Group     |    10.8 Mb |   9.4 Mb |  20.2 Mb | 2026-05-03 11:04:44 |
| ├─ edge-web-gew4.dual-gslb.spotify.com | dns_cache |     5.3 Mb |   3.7 Mb |   9.0 Mb | 2026-05-03 11:04:05 |
| ├─ edge-web.dual-gslb.spotify.com      | dns_cache |     3.7 Mb |   4.1 Mb |   7.8 Mb | 2026-05-03 11:04:44 |
| ├─ gew4-spclient.spotify.com           | tls_sni   |   674.2 kb | 584.2 kb |   1.3 Mb | 2026-05-03 11:04:16 |
| ├─ gew4-dealer.g2.spotify.com          | tls_sni   |   342.4 kb | 204.3 kb | 546.7 kb | 2026-05-03 10:31:36 |
| └─ spclient.wg.spotify.com             | tls_sni   |   194.6 kb | 274.1 kb | 468.8 kb | 2026-05-03 11:01:10 |

### 162.159.140.229

| Row                    | Sources | Downloaded | Uploaded |   Total | Last Seen           |
| ---------------------- | ------- | ---------: | -------: | ------: | ------------------- |
| Group: 162.159.140.229 | Group   |     7.9 Mb |  61.8 Mb | 69.7 Mb | 2026-05-03 11:53:51 |
| └─ :443                | raw_ip  |     7.9 Mb |  61.8 Mb | 69.7 Mb | 2026-05-03 11:53:51 |

## Domains

| Endpoint                | Downloaded | Uploaded |    Total | Last Seen           | Sources           |
| ----------------------- | ---------: | -------: | -------: | ------------------- | ----------------- |
| video.twimg.com         |     3.3 Gb |  25.7 Mb |   3.3 Gb | 2026-05-03 11:02:24 | tls_sni           |
| chatgpt.com             |   164.8 Mb | 133.0 Mb | 297.8 Mb | 2026-05-03 11:54:00 | tls_sni,dns_cache |
| pbs.twimg.com           |   142.3 Mb |   3.0 Mb | 145.3 Mb | 2026-05-03 11:02:24 | tls_sni           |
| audio-ak.spotifycdn.com |   107.6 Mb |   1.2 Mb | 108.8 Mb | 2026-05-03 11:11:14 | tls_sni           |
| api.anthropic.com       |    18.0 Mb |  44.5 Mb |  62.5 Mb | 2026-05-03 11:04:58 | tls_sni,dns_cache |

## IP Addresses

| Endpoint                 | Downloaded | Uploaded |    Total | Last Seen           | Sources |
| ------------------------ | ---------: | -------: | -------: | ------------------- | ------- |
| 2404:6800:4003:8::7:443  |     1.3 Gb |   7.9 Mb |   1.3 Gb | 2026-05-03 11:52:02 | raw_ip  |
| 2404:6800:4003:23::7:443 |     1.1 Gb |   6.9 Mb |   1.1 Gb | 2026-05-03 11:54:00 | raw_ip  |
| 2001:4488:f500:1d::d:443 |   412.2 Mb |   2.7 Mb | 414.9 Mb | 2026-05-03 11:53:43 | raw_ip  |
| 162.159.140.229:443      |     7.9 Mb |  61.8 Mb |  69.7 Mb | 2026-05-03 11:42:10 | raw_ip  |
