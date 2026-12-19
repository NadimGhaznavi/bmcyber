---
title: "MyCount application registration"
lang: en
locale: en-US
language_name: English
translation_key: bmcyber-mycount-integration
---

MyCount is the first consumer of the [version 1 application contract]({{ site.baseurl }}{% link pages/applications.md %}).
Its registration lives in `applications/mycount.json`. **Routing is off and
both journal jails are disabled.** The current MyCount development checkout
removed its BMCyber security events. These rules describe the historical
policies and cannot detect requests on that collector.

## Collector route

The declaration records `count.osoyalce.com`, HTTP backend `127.0.0.1:36666`,
GET `/health` (204) and the trusted header `X-MyCount-Client-IP`.
The loopback endpoint requires a local collector on each routing host.
Confirm the actual deployed endpoints and certificate coverage before
enabling the route. Registration leaves Caddy, DNS, router settings, CORS
and existing traffic unchanged. It does not publish the report server.

If enabled, the gateway forwards only these requests to the collector.

| Method | Path | Purpose |
| --- | --- | --- |
| POST | `/count` | Submit a visit |
| OPTIONS | `/count` | Check browser CORS permissions |
| GET | `/get_count` | Read a counter with the `site` query parameter |

The gateway denies public `GET /health` and `GET /count`. HAProxy continues
to check `/health` directly on the backend.

For a future cutover, test real requests through the gateway, including
forged headers, allowed and rejected origins, OPTIONS, counter reads,
healthy and unavailable collectors. Verify the observed numeric address
comes from the gateway and the backend accepts it only from a trusted peer.
MyCount remains responsible for CORS, validation and collection.

## Reserved detection policies

| Jail | Event | Window | Threshold |
| --- | --- | --- | --- |
| `bmcyber-mycount-flood` | `collection_request` | 60 seconds | 60 |
| `bmcyber-mycount-malformed` | `malformed_payload` | 60 seconds | 5 |

Both filters require `_SYSTEMD_UNIT=mycount-server.service`. Keep
`verified` false. Activation would require a separately authorised producer
and validation on the enforcing host. The former timestamped message format
does not satisfy this contract. The expected journal MESSAGE examples are

```text
SECURITY event=collection_request ip=192.0.2.10
SECURITY event=malformed_payload ip=2001:db8::10
```

Before considering activation, verify the event meanings with the
application owner. The original request policy counted attributable
POST requests to `/count` before validation. Malformed submissions from
allowed origins also counted toward the second threshold. Origin rejection
alone, database failures and geolocation errors did not signal malformed input.
Health checks and analytics bot classifications produced neither event.

On a disposable system verify both sides of the thresholds (59/60 and 4/5),
multiple workers, window expiry, exempt addresses and independent actions.
Review the [journal acceptance steps]({{ site.baseurl }}{% link pages/applications.md %}#journal-protection)
before any change. Native tests use synthetic records and a fake firewall.
They cannot establish live application delivery.

---

[Documentation index]({{ site.baseurl }}{% link index.md %})
