package dev.globalghost.net

/**
 * JNI binding to the Vantablack Rust core (libvantablack.so, built with
 * cargo-ndk --features vpn). One instance per VPN session; the ptr returned by
 * init() must be passed to every other call and released with destroy().
 *
 * Threading: call pump() from one dedicated thread and drain() from another —
 * they map to the desktop binary's TUN-pump and egress pumps. pump() blocks
 * on the TUN read; drain() blocks on the socket recv.
 */
object GhostCore {
    init {
        System.loadLibrary("vantablack")
    }

    /** Allocate the native core. Returns a raw pointer (0 on failure). */
    external fun init(hubFingerprint: String, storageDir: String): Long

    /** Adopt the hybrid session key (32 bytes) negotiated by the handshake. */
    external fun setSessionKey(ptr: Long, key: ByteArray)

    /**
     * Attach the TUN and the outer mesh socket.
     * @param tunFd  fd from VpnService.Builder.establish()
     * @param sockFd fd of a DatagramChannel/socket ALREADY protected via
     *               VpnService.protect() — without it the mesh traffic loops
     *               back into the TUN and dies instantly.
     * @param hubAddr hub endpoint "ip:port" (current, post-STUN)
     */
    external fun start(ptr: Long, tunFd: Int, sockFd: Int, hubAddr: String): Boolean

    /** [rxPackets, txPackets, epoch, txCounter] */
    external fun stats(ptr: Long): LongArray

    /** One TUN→mesh step (blocking TUN read). Loop on a pump thread. */
    external fun pump(ptr: Long)

    /** One mesh→TUN step (blocking socket recv). Loop on a drain thread. */
    external fun drain(ptr: Long): Boolean

    /** Free the native core. The fds remain owned by the JVM objects. */
    external fun destroy(ptr: Long)

    /** Retrieve this node's 8-byte hexadecimal identity fingerprint */
    external fun getFingerprint(ptr: Long): String

    /** Returns count of active authenticated peers (0 or 1) */
    external fun getPeersCount(ptr: Long): Int

    /** Triggers non-blocking Wi-Fi broadcast & unknown-peer discovery sweep */
    external fun scanLan(ptr: Long): Int

    /** Provide the real Wi-Fi LAN IPv4 address (bypasses tun0 routing for subnet detection). */
    external fun setLanIp(ptr: Long, lanIp: String)

    /** Send encrypted keepalives to active hub and all known peers (keeps 5G CGNAT pinholes open). */
    external fun sendKeepalives(ptr: Long)

    /** Connect to an external peer endpoint (from bootstrap tracker or manual). */
    external fun connectPeer(ptr: Long, peerAddr: String): Boolean

    /** Explicitly switch the active exit hub to peerAddr. */
    external fun selectHub(ptr: Long, peerAddr: String): Boolean

    /** Return the currently active exit hub endpoint ("ip:port"), or "" if none. */
    external fun getActiveHub(ptr: Long): String

    /** Display name of the exit gateway, e.g. "VB-S [DE-FR]" — never an address. */
    external fun getActiveHubLabel(ptr: Long): String

    /** Region of the exit gateway, e.g. "Germany · Frankfurt" — never an address. */
    external fun getActiveHubRegion(ptr: Long): String

    /** Return comma-separated list of all authenticated peer endpoints ("ip:port,..."). */
    external fun getKnownPeers(ptr: Long): String

    /** Import a vb-net:// or vb://2. invite/descriptor via Rust PeerDescriptorV2 / BlindRendezvous. */
    external fun importInvite(ptr: Long, invite: String): String

    /** Export a signed vb:// PeerDescriptorV2 invite URI for this device's endpoint. */
    external fun exportInvite(ptr: Long, endpoint: String): String

    /** Configure the BlindRendezvous URL (GHOST_RENDEZVOUS_URL). */
    external fun setRendezvousUrl(ptr: Long, url: String)

    /** Return the active connection path: "Wi-Fi Direct LAN", "5G Direct ICE", or "5G via DERP Relay". */
    external fun getConnectionPath(ptr: Long): String

    /** Return live RTT in milliseconds to the active hub, or -1 if unknown. */
    external fun getRttMs(ptr: Long): Long

    /** Return the number of seamless network handovers (Wi-Fi <-> 5G) in this session. */
    external fun getHandoverCount(ptr: Long): Long

    /** Record a network handover event in native telemetry. */
    external fun recordHandover(ptr: Long)

    /**
     * A6 — confirmed inner MTU (1200..1280). Below 1280 the caller must rebuild
     * the TUN with this size so the path cannot blackhole full-size packets.
     */
    external fun pmtuMtu(ptr: Long): Int

    /**
     * Make-before-break: hand a protected candidate socket to the core while the
     * live socket keeps carrying traffic. Ownership of `sockFd` moves to Rust.
     * Returns false when a candidate is already staged.
     */
    external fun stageSocket(ptr: Long, sockFd: Int): Boolean

    /** True once the candidate delivered a frame; the caller may then commit. */
    external fun handoverValidated(ptr: Long): Boolean

    /** Promote the candidate and release the old socket. */
    external fun commitHandover(ptr: Long): Boolean

    /** Drop the candidate; the primary socket was never replaced. */
    external fun rollbackHandover(ptr: Long): Boolean

    /** Swap the TUN file descriptor when upgrading from Local Ad-Shield to Full Tunnel. */
    external fun updateTun(ptr: Long, tunFd: Int)

    /** Enable or disable built-in DNS ad & tracker blocking. */
    external fun setAdblockEnabled(enabled: Boolean)

    /** Return total number of ad/tracker DNS queries blocked in this session. */
    external fun getAdsBlocked(): Long

    /** Enable or disable Threat / Malware Shield blocking. */
    external fun setThreatShieldEnabled(enabled: Boolean)

    /** Return total number of Threat Shield blocks in this session. */
    external fun getThreatShieldBlocked(): Long

    /** Add a domain/host to the local Threat Shield allowlist. */
    external fun allowThreatShieldDomain(domain: String)

    /** Return JSON snapshot of Threat Shield state and recent blocks. */
    external fun getThreatShieldJson(): String

    /** Enable or disable an experimental mesh capability by key. */
    external fun setExperimentalFlag(key: String, enabled: Boolean)

    /** Set the operating regime ("fast", "shielded", "ghost", "vantablack"). */
    external fun setRegime(regime: String)

    /** Enable or disable post-quantum QEL key mixing. */
    external fun setQelEnabled(enabled: Boolean)

    /** Return JSON truth ledger from `v2::api::xray` for the active node. */
    external fun getXrayJson(ptr: Long): String

    /**
     * Wrap a VpnService.protect()-ed TCP/443 socket in a TLS 1.3 REALITY front
     * bridge and return the local loopback UDP endpoint ("127.0.0.1:<port>"),
     * or "" on failure. Used on UDP-blocked corporate/hotel Wi-Fi.
     */
    external fun startTcpFallback(ptr: Long, tcpFd: Int, sni: String): String

    /** Returns true while the active TCP/443 REALITY/WSS fallback bridge thread is alive. */
    external fun isTcpFallbackAlive(ptr: Long): Boolean

    /** Stop the active TCP/443 REALITY front fallback bridge, if any. */
    external fun stopTcpFallback(ptr: Long)
}
