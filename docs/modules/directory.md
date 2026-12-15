# Module note: exit-gateway directory (`VB-S [DE-FR]`)

**Code:** `src/ghost/net/directory.rs` (`ExitGateway`, `VB_S_DE_FR`, `BUILTIN`,
`for_addr`, `display_for_addr`, `UNKNOWN_LABEL`). Surfaced by `/api/status` in
`src/control.rs`; consumed by the desktop dashboard
(`assets/wan_dashboard.html`) and by Android
(`GhostVpnService.kt`, `MainActivity.kt`).

## What it is

The release ships with **one** configured exit gateway, defined in exactly one
place: name, country, city and wire address. The purpose is presentational as
much as operational — a user is shown where their traffic leaves, never where
the box sits. A raw `ip:port` on a settings card is an operational detail with
no use to the person holding the phone.

| field | value |
| :-- | :-- |
| `label` | `VB-S [DE-FR]` |
| `country` | `Germany` |
| `city` | `Frankfurt` |
| `addr` | `94.237.84.133:443` (never rendered) |

Naming: **V**anta**B**lack **S**erver, `DE` = country of the VPS, `FR` = first
two letters of the city.

## API

- `builtin() -> &'static ExitGateway` — the one gateway this build is configured
  with.
- `BUILTIN: [&ExitGateway; 1]` — the table, in picker order.
- `for_addr(addr: &str) -> Option<&'static ExitGateway>` — exact socket-address
  lookup. Leading/trailing whitespace is trimmed and an optional `udp://` or
  `tcp://` scheme is accepted; the address must parse as `SocketAddr` and match
  the stored one exactly (host **and** port).
- `ExitGateway::name()` → `VB-S [DE-FR]`, `region()` → `Germany · Frankfurt`,
  `display()` → `VB-S [DE-FR] · Germany · Frankfurt`.
- `display_for_addr(addr) -> String` — the **only** function a UI should call.
  Returns `display()` for a known address and `UNKNOWN_LABEL` (`Mesh exit`)
  otherwise. It cannot return the address: the string is built from `label`,
  `country` and `city` only.
- `UNKNOWN_LABEL = "Mesh exit"` — deliberately says nothing about location,
  because there is nothing true to say about an exit outside the table.

## Wire / HTTP shape

`/api/status` gains an `exit_gateways` array (`src/control.rs`):

```json
"exit_gateways": [ { "label": "VB-S [DE-FR]", "region": "Germany · Frankfurt", "builtin": true } ]
```

The address is not in the payload. The dashboard (`STATE.exitGateways`,
`getActiveHubLabel()`/`getActiveHubRegion()`) and Android
(`getActiveHubLabel()`, `getActiveHubRegion()`) render the name and region and
fall back to `VB-S [DE-FR]` / `Germany · Frankfurt` only when the array is
absent.

## Invariants

- **Exactly one gateway.** `BUILTIN.len() == 1` is asserted by the tests; adding
  a second is a deliberate change, not a configuration.
- **The display string contains no address.** No `:`, no `94.237`, no port —
  asserted by `the_label_names_country_and_city_not_the_address`.
- **Exact lookup, no resolution.** `for_addr` does not resolve hostnames and does
  not accept a different port; `94.237.84.133:444` and `10.66.0.1:443` are
  unknown exits.
- **An unknown exit reveals nothing.** `display_for_addr` returns `Mesh exit`
  for `192.0.2.7:45001` without echoing the input.
- **No environment variable can relabel it.** The address is compiled in; the
  only way to change the shipped gateway is a code change and a release.

## Tests

In `src/ghost/net/directory.rs`:

- `the_label_names_country_and_city_not_the_address`
- `the_table_is_exactly_the_one_configured_gateway`
- `lookups_match_the_stored_address_and_nothing_else`
- `an_unknown_exit_is_named_without_its_address`

There is no test asserting the `/api/status` JSON shape itself; the array is
built in `src/control.rs` from `BUILTIN`, so the table tests cover the values
and the dashboard falls back safely if the field ever disappears.
