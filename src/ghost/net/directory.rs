//! Built-in exit-gateway directory.
//!
//! The release ships with one configured exit gateway. It lives here — name,
//! country, city and address, in exactly one place — because the exit node is a
//! fixed operational choice rather than something retyped per install, and
//! because there is exactly one of it to keep correct.
//!
//! **The end user is shown the name, never the address.** A raw `ip:port` on a
//! settings card is an operational detail (and a small privacy detail) that the
//! person holding the phone has no use for; `VB-S [DE-FR] · Germany ·
//! Frankfurt` says where the traffic leaves without saying where the box sits.
//! [`display_for_addr`] is therefore the only function a UI should call, and it
//! cannot return an address.
//!
//! Naming: `VB-S [DE-FR]` = **V**anta**B**lack **S**erver, `DE` = the country
//! of the VPS, `FR` = the first two letters of its city (Frankfurt).

/// One configured exit gateway.
pub struct ExitGateway {
    /// Short name shown to the user, e.g. `VB-S [DE-FR]`.
    pub label: &'static str,
    /// Country of the VPS, e.g. `Germany`.
    pub country: &'static str,
    /// City of the VPS, e.g. `Frankfurt`.
    pub city: &'static str,
    /// The address used on the wire. Never rendered by a UI.
    pub addr: &'static str,
}

impl ExitGateway {
    /// `VB-S [DE-FR]` — the short name.
    pub fn name(&self) -> &'static str {
        self.label
    }

    /// `Germany · Frankfurt` — the region, without the address.
    pub fn region(&self) -> String {
        format!("{} · {}", self.country, self.city)
    }

    /// `VB-S [DE-FR] · Germany · Frankfurt` — what a UI shows.
    pub fn display(&self) -> String {
        format!("{} · {}", self.label, self.region())
    }
}

/// The Frankfurt exit node (`94.237.84.133:443`).
pub const VB_S_DE_FR: ExitGateway = ExitGateway {
    label: "VB-S [DE-FR]",
    country: "Germany",
    city: "Frankfurt",
    addr: "94.237.84.133:443",
};

/// Every built-in exit gateway, in the order a picker shows them.
pub const BUILTIN: [&ExitGateway; 1] = [&VB_S_DE_FR];

/// The exit gateway this release is configured with.
pub fn builtin() -> &'static ExitGateway {
    &VB_S_DE_FR
}

/// Shown for an exit whose address is not in the built-in table. Deliberately
/// says nothing about where it is, because there is nothing true to say.
pub const UNKNOWN_LABEL: &str = "Mesh exit";

/// Looks a gateway up by `host:port` (an exact socket address, optionally
/// prefixed with a scheme). Returns `None` for anything not in the table.
pub fn for_addr(addr: &str) -> Option<&'static ExitGateway> {
    let raw = addr.trim();
    let raw = raw
        .strip_prefix("udp://")
        .or_else(|| raw.strip_prefix("tcp://"))
        .unwrap_or(raw);
    let want: std::net::SocketAddr = raw.parse().ok()?;
    BUILTIN.iter().copied().find(|g| {
        g.addr
            .parse::<std::net::SocketAddr>()
            .map(|a| a == want)
            .unwrap_or(false)
    })
}

/// Display name for an exit address: the built-in name, or [`UNKNOWN_LABEL`].
/// This never returns the address itself — that is the point of it.
pub fn display_for_addr(addr: &str) -> String {
    match for_addr(addr) {
        Some(g) => g.display(),
        None => UNKNOWN_LABEL.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_label_names_country_and_city_not_the_address() {
        let g = builtin();
        assert_eq!(g.name(), "VB-S [DE-FR]");
        assert!(g.name().starts_with("VB-S ["));
        // DE = country, FR = first two letters of the city
        assert_eq!(g.label, format!("VB-S [{}-FR]", "DE"));
        assert_eq!(g.region(), "Germany · Frankfurt");
        assert!(!g.display().contains(':'));
        assert!(!g.display().contains(g.addr));
        assert!(!g.display().contains("94.237"));
    }

    #[test]
    fn the_table_is_exactly_the_one_configured_gateway() {
        assert_eq!(BUILTIN.len(), 1);
        assert_eq!(builtin().addr, "94.237.84.133:443");
        let parsed = builtin()
            .addr
            .parse::<std::net::SocketAddr>()
            .expect("the stored address must parse");
        assert_eq!(parsed.port(), 443);
        assert!(!parsed.ip().is_loopback());
        assert!(!parsed.ip().is_unspecified());
    }

    #[test]
    fn lookups_match_the_stored_address_and_nothing_else() {
        assert!(for_addr("94.237.84.133:443").is_some());
        assert!(for_addr(" 94.237.84.133:443 ").is_some());
        assert!(for_addr("udp://94.237.84.133:443").is_some());
        assert!(for_addr("94.237.84.133:444").is_none());
        assert!(for_addr("10.66.0.1:443").is_none());
        assert!(for_addr("").is_none());
        assert!(for_addr("not-an-address").is_none());
    }

    #[test]
    fn an_unknown_exit_is_named_without_its_address() {
        let shown = display_for_addr("192.0.2.7:45001");
        assert_eq!(shown, UNKNOWN_LABEL);
        assert!(!shown.contains("192.0.2.7"));
        assert!(!shown.contains(':'));
        assert_eq!(
            display_for_addr("94.237.84.133:443"),
            "VB-S [DE-FR] · Germany · Frankfurt"
        );
    }
}
