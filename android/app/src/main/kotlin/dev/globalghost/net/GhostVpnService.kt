package dev.globalghost.net

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.IBinder
import android.os.ParcelFileDescriptor
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketAddress
import java.nio.channels.DatagramChannel

/**
 * The Android VPN service. Wires the Rust core (GhostCore) to VpnService:
 * configures the TUN, creates + protects the outer UDP socket, and restarts
 * the pumps on network changes (Wi-Fi â†’ LTE handover) without dropping the
 * tunnel state â€” the hub-side re-anchor ladder makes the 5-tuple change
 * invisible to the session.
 */
class GhostVpnService : VpnService() {

    private var ptr: Long = 0
    private var tun: ParcelFileDescriptor? = null
    private var channel: DatagramChannel? = null
    private var pumpThread: Thread? = null
    private var drainThread: Thread? = null
    private var bootstrapThread: Thread? = null
    @Volatile private var running = false
    private var hubFp: String = ""
    private var hubAddr: SocketAddress? = null
    private var dnsServer: String = "10.66.0.1"
    private var searchDomain: String? = null
    private var activeNetwork: Network? = null
    @Volatile private var rendezvousUrl: String = DEFAULT_RENDEZVOUS_URL
    @Volatile private var fullTunnelActive = false
    @Volatile private var tcpFallbackActive = false
    @Volatile private var tcpFallbackAttempts = 0
    @Volatile private var tunMtu = 1280
    private val tunnelLock = Any()

    private val cm by lazy { getSystemService(ConnectivityManager::class.java) }

    override fun onCreate() {
        super.onCreate()
        appContext = applicationContext
        startForegroundServiceNotification()
        // Handover: listen ONLY for real underlying physical networks (Wi-Fi, Cellular) - NOT VPN.
        try {
            val req = android.net.NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build()
            cm.registerNetworkCallback(req, handoverCallback)
        } catch (_: Throwable) {}
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent == null || intent.action == ACTION_STOP) {
            shutdown()
            stopSelf()
            return START_NOT_STICKY
        }

        hubFp = intent.getStringExtra(EXTRA_HUB_FP)?.trim() ?: hubFp
        intent.getStringExtra(EXTRA_HUB_ADDR)?.trim()?.let {
            val s = it.replace(" ", "")
            if (s.isNotEmpty() && !s.equals("auto", ignoreCase = true)) {
                val host: String
                val port: Int
                if (s.contains(':')) {
                    host = s.substringBeforeLast(':')
                    port = s.substringAfterLast(':').toIntOrNull() ?: 55225
                } else if (s.count { c -> c == '.' } == 4) {
                    host = s.substringBeforeLast('.')
                    port = s.substringAfterLast('.').toIntOrNull() ?: 55225
                } else {
                    host = s
                    port = 55225
                }
                if (port in 1..65535 && host.isNotEmpty()) {
                    // createUnresolved avoids blocking DNS lookups on the main thread (prevents NetworkOnMainThreadException)
                    hubAddr = InetSocketAddress.createUnresolved(host, port)
                }
            } else {
                hubAddr = null
            }
        }
        dnsServer = intent.getStringExtra(EXTRA_DNS) ?: dnsServer
        searchDomain = intent.getStringExtra(EXTRA_SEARCH_DOMAIN)
            ?.trim()
            ?.takeIf { it.isNotEmpty() }
        if (hubFp.isEmpty()) {
            hubFp = "auto"
        }
        if (ptr == 0L) {
            val storageDir = try { filesDir.absolutePath } catch (_: Throwable) { "" }
            ptr = GhostCore.init(hubFp, storageDir)
            if (ptr == 0L) { shutdown(); stopSelf(); return START_NOT_STICKY }
            activePtr = ptr
        }
        intent.getStringExtra(EXTRA_RENDEZVOUS_URL)?.trim()?.takeIf { it.isNotEmpty() }?.let { url ->
            rendezvousUrl = url
            try { GhostCore.setRendezvousUrl(ptr, url) } catch (_: Throwable) {}
        }
        val queuedInvite = intent.getStringExtra(EXTRA_INVITE)?.trim()?.takeIf { it.isNotEmpty() }
        Thread {
            startTunnel(pendingInviteUri = queuedInvite)
        }.start()
        return START_NOT_STICKY
    }

    @Synchronized
    private fun startTunnel(network: Network? = null, pendingInviteUri: String? = null) {
        val targetNetwork = network ?: activeNetwork ?: if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) cm.activeNetwork else null
        activeNetwork = targetNetwork

        stopPumps()
        try { channel?.close() } catch (_: Throwable) {}
        try { tun?.close() } catch (_: Throwable) {}
        channel = null; tun = null

        val fpHex = try { GhostCore.getFingerprint(ptr) } catch (_: Throwable) { "" }
        val hostByte = ((fpHex.take(4).toIntOrNull(16) ?: 10) % 240) + 10

        fun buildTun(fullTunnel: Boolean): ParcelFileDescriptor? {
            val builder = Builder()
                .setSession(if (fullTunnel) "Vantablack Mesh" else "Vantablack Ad-Shield")
                .addAddress("10.66.0.$hostByte", 24)
                .addRoute("10.66.0.0", 24)
                .addRoute("10.66.0.1", 32)
                // C3: the IPv6 side of the same overlay. Without an address and
                // a route, v6 traffic would leave the device directly while
                // the tunnel is up — a leak, not a policy choice.
                .addAddress("fd00:66::${Integer.toHexString(hostByte)}", 64)
                .addRoute("fd00:66::", 64)
                // Must match Rust `vpn::TUN_MTU` (`AndroidTun::mtu()`); the
                // mesh never fragments a tunnel datagram, so the inner MTU is
                // the only place a larger segment size can come from.
                .setMtu(tunMtu)
                .setBlocking(true)

            if (fullTunnel) {
                builder.addRoute("0.0.0.0", 0)
                builder.addRoute("::", 0)
            } else {
                // Also intercept hardcoded Google DNS (8.8.8.8 / 8.8.4.4) in Local Ad-Shield mode;
                // allowed queries are forwarded to 1.1.1.1 / 9.9.9.9 so this cannot loop.
                builder.addRoute("8.8.8.8", 32)
                builder.addRoute("8.8.4.4", 32)
            }

            val customDns = dnsServer.trim()
            val addedCustomDns = ArrayList<String>()
            if (customDns.isNotEmpty() && !customDns.equals("auto", ignoreCase = true)) {
                for (part in customDns.split(",", " ", ";")) {
                    val candidate = part.trim()
                    if (candidate.isNotEmpty()) {
                        try {
                            builder.addDnsServer(candidate)
                            addedCustomDns.add(candidate)
                        } catch (_: Throwable) {}
                    }
                }
            }
            if (addedCustomDns.isEmpty()) {
                builder.addDnsServer("10.66.0.1")
                activeDnsDisplay = if (fullTunnel) "Auto (Mesh 10.66.0.1)" else "Ad-Shield (10.66.0.1)"
            } else {
                if (!addedCustomDns.contains("10.66.0.1")) {
                    try { builder.addDnsServer("10.66.0.1") } catch (_: Throwable) {}
                }
                activeDnsDisplay = addedCustomDns.joinToString(", ")
            }

            searchDomain?.let { builder.addSearchDomain(it) }
            val bypassRaw = getSharedPreferences("vantablack_prefs", MODE_PRIVATE)
                .getString("split_tunnel_packages", "") ?: ""
            for (rawPkg in bypassRaw.split(",", "\n", ";", " ")) {
                val pkg = rawPkg.trim()
                if (pkg.isNotEmpty() && pkg != packageName) {
                    try {
                        builder.addDisallowedApplication(pkg)
                    } catch (_: Throwable) {}
                }
            }
            return builder.establish()
        }

        // Start in safe Local Ad-Shield mode (10.66.0.1/32 only) so normal internet
        // works immediately even before an Exit Hub handshake completes.
        fullTunnelActive = false
        tun = buildTun(fullTunnel = false)
        val tunFd = tun?.fd ?: run { stopSelf(); return }

        // 2. Outer UDP socket: bind to standard mesh port 55225 (with fallback), enable broadcast, and PROTECT.
        // Do NOT call network.bindSocket(ch.socket()) — on dual-SIM/cellular+Wi-Fi devices, explicit
        // netId fwmark binding bypasses Android's local_network table (rule 20000) and forces LAN
        // packets out cellular (ccmni). VpnService.protect() alone sets fwmark 0x20000 so both LAN
        // (wlan0) and default WAN routes work seamlessly.
        val ch = DatagramChannel.open()
        ch.configureBlocking(true)
        ch.socket().broadcast = true
        ch.socket().reuseAddress = true
        try {
            ch.socket().receiveBufferSize = 4 * 1024 * 1024
            ch.socket().sendBufferSize = 4 * 1024 * 1024
        } catch (_: Throwable) {}
        try {
            ch.socket().bind(InetSocketAddress(java.net.InetAddress.getByName("0.0.0.0"), 55225))
        } catch (_: Throwable) {
            try {
                ch.socket().bind(InetSocketAddress("0.0.0.0", 55225))
            } catch (_: Throwable) {
                ch.socket().bind(null)
            }
        }
        protect(ch.socket()) // protect BEFORE send: no packet may ever leave unprotected
        val sockFd = ParcelFileDescriptor.fromDatagramSocket(ch.socket()).detachFd()
        protect(sockFd)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP_MR1) {
            setUnderlyingNetworks(if (targetNetwork != null) arrayOf(targetNetwork) else null)
        }
        channel = ch

        // 3. Native core takes both fds.
        val hubAddrStr = if (hubAddr != null) {
            val h = hubAddr as InetSocketAddress
            if (h.isUnresolved) {
                "${h.hostName}:${h.port}"
            } else {
                "${h.address?.hostAddress ?: h.hostName}:${h.port}"
            }
        } else {
            "auto"
        }
        currentHubAddr = hubAddrStr
        if (!GhostCore.start(ptr, tunFd, sockFd, hubAddrStr)) {
            stopSelf(); return
        }
        if (!pendingInviteUri.isNullOrEmpty()) {
            try { GhostCore.importInvite(ptr, pendingInviteUri) } catch (_: Throwable) {}
        }
        val activeHub = try { GhostCore.getActiveHub(ptr) } catch (_: Throwable) { "" }
        if (activeHub.isNotEmpty()) {
            currentHubAddr = activeHub
            val upgraded = buildTun(fullTunnel = true)
            if (upgraded != null) {
                val oldTun = tun
                tun = upgraded
                try { GhostCore.updateTun(ptr, upgraded.fd) } catch (_: Throwable) {}
                try { oldTun?.close() } catch (_: Throwable) {}
                fullTunnelActive = true
            }
        } else {
            currentHubAddr = "adblock"
        }

        // 4. Pumps: TUN→mesh and mesh→TUN (map the desktop binary's pumps).
        running = true
        isRunning = true
        activeNetwork = targetNetwork
        pumpThread = Thread {
            while (running) {
                try { GhostCore.pump(ptr) } catch (_: Throwable) { break }
            }
        }.apply { name = "ggn-pump"; start() }
        drainThread = Thread {
            while (running) {
                try { GhostCore.drain(ptr) } catch (_: Throwable) { break }
            }
        }.apply { name = "ggn-drain"; start() }

        // 5. Bootstrap sync: keep 5G NAT pinholes open every 15s, sync Cloudflare tracker, and sweep unknown LAN peers
        bootstrapThread = Thread {
            var tick = 0
            while (running) {
                try {
                    val lanIp = getLocalIpAddress()
                    try {
                        GhostCore.setLanIp(ptr, lanIp)
                    } catch (_: Throwable) {}

                    // 1. Keep 5G CGNAT pinholes and PC peer sessions alive every 15s
                    try {
                        GhostCore.sendKeepalives(ptr)
                    } catch (_: Throwable) {}

                    // 2. Non-blocking LAN sweep on startup and every 60s (skips already-connected peers)
                    if (tick % 4 == 0) {
                        val mLock = try {
                            val wm = appContext?.getSystemService(Context.WIFI_SERVICE) as? android.net.wifi.WifiManager
                            wm?.createMulticastLock("vantablack_lan_scan")?.apply {
                                setReferenceCounted(false)
                                acquire()
                            }
                        } catch (_: Throwable) { null }
                        try {
                            GhostCore.scanLan(ptr)
                        } catch (_: Throwable) {} finally {
                            try { mLock?.release() } catch (_: Throwable) {}
                        }
                    }

                    // Check if a previously started TCP/WSS fallback bridge exited.
                    if (tcpFallbackActive) {
                        val alive = try { GhostCore.isTcpFallbackAlive(ptr) } catch (_: Throwable) { false }
                        if (!alive) {
                            tcpFallbackActive = false
                            tcpFallbackStatus = "Fallback disconnected — retrying…"
                        }
                    }

                    // 2b. If a custom Cloudflare-fronted WSS origin (e.g. edge.kellersystems.dev)
                    // is configured and no UDP hub is active yet, try WSS immediately without
                    // waiting for fetchBootstrapPeers() or the 15s tick delay.
                    val preActive = try { GhostCore.getActiveHub(ptr) } catch (_: Throwable) { "" }
                    if (preActive.isEmpty() && !tcpFallbackActive && tcpFallbackAttempts < 3) {
                        val prefs = getSharedPreferences("vantablack_prefs", MODE_PRIVATE)
                        val token = prefs.getString("reality_token", "")?.trim().orEmpty()
                        val origin = cleanHost(
                            prefs.getString("reality_origin", "www.cloudflare.com") ?: "www.cloudflare.com"
                        ).ifEmpty { "www.cloudflare.com" }
                        if (token.isNotEmpty() && !origin.equals("www.cloudflare.com", ignoreCase = true)) {
                            tcpFallbackAttempts++
                            tryStartTcpFallback(ptr, origin, "ws:$token@$origin")
                        }
                    }

                    // 3. Sync with Cloudflare Worker tracker (non-blocking connectPeer skips already-connected peers)
                    val fp = try { GhostCore.getFingerprint(ptr) } catch (_: Throwable) { "" }
                    val selfEndpoint = if (lanIp.isNotEmpty() && lanIp != "127.0.0.1") "$lanIp:55225" else ""
                    val peers = fetchBootstrapPeers(activeNetwork, fp, lanIp, rendezvousUrl)
                    for (peer in peers) {
                        if (!running) break
                        if (peer == selfEndpoint) continue
                        try {
                            GhostCore.connectPeer(ptr, peer)
                        } catch (_: Throwable) {}
                    }
                    try {
                        val active = GhostCore.getActiveHub(ptr)
                        if (active.isNotEmpty()) {
                            currentHubAddr = active
                            if (!fullTunnelActive) {
                                val upgraded = buildTun(fullTunnel = true)
                                if (upgraded != null) {
                                    val oldTun = tun
                                    tun = upgraded
                                    try { GhostCore.updateTun(ptr, upgraded.fd) } catch (_: Throwable) {}
                                    try { oldTun?.close() } catch (_: Throwable) {}
                                    fullTunnelActive = true
                                }
                            }
                        } else {
                            currentHubAddr = "adblock"
                            if (fullTunnelActive) {
                                // Hub became unreachable (e.g. Wi-Fi -> 5G handover): drop back to DNS-only
                                // Ad-Shield mode so 5G internet never blackholes while seeking a WAN peer.
                                val downgraded = buildTun(fullTunnel = false)
                                if (downgraded != null) {
                                    val oldTun = tun
                                    tun = downgraded
                                    try { GhostCore.updateTun(ptr, downgraded.fd) } catch (_: Throwable) {}
                                    try { oldTun?.close() } catch (_: Throwable) {}
                                    fullTunnelActive = false
                                }
                            }
                            if (!tcpFallbackActive && tick >= 1 && tcpFallbackAttempts < 3) {
                                val prefs = getSharedPreferences("vantablack_prefs", MODE_PRIVATE)
                                val token = prefs.getString("reality_token", "")?.trim().orEmpty()
                                val origin = prefs.getString("reality_origin", "www.cloudflare.com")?.trim().orEmpty()
                                    .ifEmpty { "www.cloudflare.com" }
                                val sni = configuredRealitySni()
                                if (sni.isNotEmpty()) {
                                    tcpFallbackAttempts++
                                    // If a custom Cloudflare-fronted hostname (e.g. edge.kellersystems.dev)
                                    // is configured, dial it directly over WSS on TCP/443 first so blocked
                                    // VPS IP subnets are bypassed via Cloudflare's edge.
                                    var connected = false
                                    if (token.isNotEmpty() && !origin.equals("www.cloudflare.com", ignoreCase = true)) {
                                        connected = tryStartTcpFallback(ptr, origin, "ws:$token@$origin")
                                    }
                                    if (!connected) {
                                        val candidates = LinkedHashSet<String>()
                                        (hubAddr as? InetSocketAddress)?.let { h ->
                                            val host = h.address?.hostAddress ?: h.hostName
                                            if (host.isNotEmpty()) candidates.add(host)
                                        }
                                        for (peer in peers) {
                                            val host = peer.substringBeforeLast(':').trim()
                                            if (host.isNotEmpty()) candidates.add(host)
                                        }
                                        for (host in candidates) {
                                            if (!running) break
                                            if (tryStartTcpFallback(ptr, host, sni)) break
                                        }
                                    }
                                }
                            }
                        }
                        // A6: the probe ladder proved the path clamps below 1280;
                        // the only way to shrink the inner MTU is a TUN rebuild.
                        val pathMtu = try { GhostCore.pmtuMtu(ptr) } catch (_: Throwable) { tunMtu }
                        if (fullTunnelActive && pathMtu in 1200..1279 && pathMtu != tunMtu) {
                            tunMtu = pathMtu
                            val shrunk = buildTun(fullTunnel = true)
                            if (shrunk != null) {
                                val oldTun = tun
                                tun = shrunk
                                try { GhostCore.updateTun(ptr, shrunk.fd) } catch (_: Throwable) {}
                                try { oldTun?.close() } catch (_: Throwable) {}
                            }
                        }
                        val known = GhostCore.getKnownPeers(ptr)
                            .split(",")
                            .map { it.trim() }
                            .filter { it.isNotEmpty() }
                        discoveredPeersList = known
                    } catch (_: Throwable) {}
                } catch (_: Throwable) {}

                tick++
                // Keepalive & tracker sync every 15 seconds
                for (i in 0 until 15) {
                    if (!running) break
                    try { Thread.sleep(1000) } catch (_: Throwable) { break }
                }
            }
        }.apply { name = "ggn-bootstrap"; start() }
    }

    private val handoverCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            val caps = cm.getNetworkCapabilities(network) ?: return
            if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) return
            if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) return

            val currentCaps = activeNetwork?.let { cm.getNetworkCapabilities(it) }
            val currentIsWifi = currentCaps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true
            val newIsWifi = caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)

            // Do not let cellular onAvailable override an active Wi-Fi network
            if (activeNetwork != null && currentIsWifi && !newIsWifi) {
                return
            }

            if (activeNetwork != network) {
                val wasConnected = activeNetwork != null
                activeNetwork = network
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP_MR1) {
                    setUnderlyingNetworks(arrayOf(network))
                }
                channel?.socket()?.let { sock ->
                    protect(sock)
                }
                if (!newIsWifi) {
                    try { GhostCore.setLanIp(ptr, "") } catch (_: Throwable) {}
                }
                if (wasConnected && ptr != 0L) {
                    tcpFallbackAttempts = 0
                    makeBeforeBreak(network)
                }
            }
        }

        override fun onLost(network: Network) {
            if (activeNetwork == network) activeNetwork = null
        }
    }

    /**
     * Make-before-break handover: open and protect a candidate socket, stage it
     * in the core, and only close the current socket once the candidate has
     * carried a frame. A candidate that never answers is rolled back, so a
     * failed Wi-Fi → 5G switch cannot take the working path down with it.
     */
    private fun makeBeforeBreak(network: Network) {
        val p = ptr
        if (p == 0L || !running) return
        val old = channel
        var next: DatagramChannel? = null
        try {
            next = DatagramChannel.open()
            next.configureBlocking(true)
            next.socket().broadcast = true
            next.socket().reuseAddress = true
            try {
                next.socket().receiveBufferSize = 4 * 1024 * 1024
                next.socket().sendBufferSize = 4 * 1024 * 1024
            } catch (_: Throwable) {}
            // Port 0: the hub learns the new source from the validation probe.
            next.socket().bind(InetSocketAddress("0.0.0.0", 0))
            protect(next.socket())
            val candidateFd = ParcelFileDescriptor.fromDatagramSocket(next.socket()).detachFd()
            protect(candidateFd)
            if (!GhostCore.stageSocket(p, candidateFd)) {
                try { next.close() } catch (_: Throwable) {}
                return
            }
            val candidate = next
            Thread {
                val deadline = System.currentTimeMillis() + 2500
                var ok = false
                while (System.currentTimeMillis() < deadline && running) {
                    if (GhostCore.handoverValidated(p)) { ok = true; break }
                    try { Thread.sleep(50) } catch (_: Throwable) { break }
                }
                if (ok && GhostCore.commitHandover(p)) {
                    try { old?.close() } catch (_: Throwable) {}
                    channel = candidate
                    try { GhostCore.recordHandover(p) } catch (_: Throwable) {}
                } else {
                    try { GhostCore.rollbackHandover(p) } catch (_: Throwable) {}
                    try { candidate.close() } catch (_: Throwable) {}
                }
            }.apply { name = "ggn-handover"; start() }
        } catch (_: Throwable) {
            try { next?.close() } catch (_: Throwable) {}
        }
    }

    private fun stopPumps() {
        running = false
        // Close sockets and TUN file descriptor first so blocking native read/recv syscalls immediately unblock
        try { channel?.close() } catch (_: Throwable) {}
        try { tun?.close() } catch (_: Throwable) {}
        channel = null
        tun = null

        pumpThread?.interrupt()
        drainThread?.interrupt()
        bootstrapThread?.interrupt()
        pumpThread?.join(300)
        drainThread?.join(300)
        bootstrapThread?.join(300)
        pumpThread = null
        drainThread = null
        bootstrapThread = null
    }

    override fun onRevoke() {
        shutdown()
        stopSelf()
    }

    private fun startForegroundServiceNotification() {
        val channelId = "ggn-vpn"
        val manager = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            manager.createNotificationChannel(
                NotificationChannel(channelId, "Vantablack VPN", NotificationManager.IMPORTANCE_LOW)
            )
        }
        val disconnectIntent = Intent(this, GhostVpnService::class.java).apply {
            action = ACTION_STOP
        }
        val pendingDisconnect = android.app.PendingIntent.getService(
            this, 1, disconnectIntent,
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M)
                android.app.PendingIntent.FLAG_UPDATE_CURRENT or android.app.PendingIntent.FLAG_IMMUTABLE
            else
                android.app.PendingIntent.FLAG_UPDATE_CURRENT
        )
        val openAppIntent = Intent(this, MainActivity::class.java)
        val pendingOpenApp = android.app.PendingIntent.getActivity(
            this, 0, openAppIntent,
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M)
                android.app.PendingIntent.FLAG_UPDATE_CURRENT or android.app.PendingIntent.FLAG_IMMUTABLE
            else
                android.app.PendingIntent.FLAG_UPDATE_CURRENT
        )

        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, channelId)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        val notification = builder
            .setContentTitle("Vantablack")
            .setContentText("Secure mesh tunnel active")
            .setSmallIcon(android.R.drawable.stat_sys_warning)
            .setContentIntent(pendingOpenApp)
            .addAction(android.R.drawable.ic_menu_close_clear_cancel, "Disconnect", pendingDisconnect)
            .setOngoing(true)
            .build()
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                startForeground(2270, notification, android.content.pm.ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
            } else {
                startForeground(2270, notification)
            }
        } catch (_: Throwable) {
            try { startForeground(2270, notification) } catch (_: Throwable) {}
        }
    }

    private fun shutdown() {
        running = false
        isRunning = false
        activeNetwork = null
        discoveredPeersList = emptyList()
        currentHubAddr = "auto"
        val p = activePtr
        activePtr = 0L
        ptr = 0L

        stopPumps()

        if (p != 0L) {
            if (tcpFallbackActive) {
                try { GhostCore.stopTcpFallback(p) } catch (_: Throwable) {}
            }
            try { GhostCore.destroy(p) } catch (_: Throwable) {}
        }
        tcpFallbackActive = false
        tcpFallbackAttempts = 0
        tcpFallbackStatus = ""

        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                stopForeground(STOP_FOREGROUND_REMOVE)
            } else {
                @Suppress("DEPRECATION")
                stopForeground(true)
            }
        } catch (_: Throwable) {}
    }

    private fun configuredRealitySni(): String {
        val prefs = getSharedPreferences("vantablack_prefs", MODE_PRIVATE)
        val explicitSni = prefs.getString("reality_sni", "")?.trim().orEmpty()
        if (explicitSni.isNotEmpty()) return explicitSni
        val token = prefs.getString("reality_token", "")?.trim().orEmpty()
        if (token.isEmpty()) return ""
        val origin = prefs.getString("reality_origin", "www.cloudflare.com")?.trim().orEmpty()
            .ifEmpty { "www.cloudflare.com" }
        return "$token.$origin"
    }

    private fun cleanHost(raw: String): String {
        return raw.trim()
            .removePrefix("https://")
            .removePrefix("http://")
            .removePrefix("wss://")
            .removePrefix("ws://")
            .substringBefore("/")
            .substringBefore(":")
            .trim()
    }

    private fun tryStartTcpFallback(p: Long, hubHost: String, sni: String): Boolean {
        val host = cleanHost(hubHost)
        val mode = if (sni.startsWith("ws:")) "WSS" else "REALITY"
        tcpFallbackStatus = "Connecting $mode $host:443…"
        var sock: Socket? = null
        return try {
            val tcp = Socket()
            sock = tcp
            tcp.tcpNoDelay = true
            protect(tcp)
            tcp.connect(InetSocketAddress(host, 443), 5000)
            val fd = ParcelFileDescriptor.fromSocket(tcp).detachFd()
            sock = null
            val bridgeAddr = GhostCore.startTcpFallback(p, fd, sni)
            if (bridgeAddr.isNotEmpty() && !bridgeAddr.startsWith("ERR:")) {
                tcpFallbackActive = true
                tcpFallbackStatus = "$mode active → $host:443"
                GhostCore.connectPeer(p, bridgeAddr)
                android.util.Log.i("Vantablack", "TCP/443 $mode fallback active -> $host:443 via $bridgeAddr")
                true
            } else {
                tcpFallbackStatus = "$mode failed ($host): ${bridgeAddr.ifEmpty { "no response" }}"
                false
            }
        } catch (t: Throwable) {
            tcpFallbackStatus = "$mode connect err ($host): ${t.message ?: t.javaClass.simpleName}"
            android.util.Log.w("Vantablack", "TCP/443 $mode fallback to $host:443 failed: ${t.message}")
            try { sock?.close() } catch (_: Throwable) {}
            false
        }
    }

    override fun onDestroy() {
        try { cm.unregisterNetworkCallback(handoverCallback) } catch (_: Throwable) {}
        shutdown()
        super.onDestroy()
    }

    companion object {
        @Volatile private var appContext: Context? = null
        @Volatile var tcpFallbackStatus: String = ""
        const val ACTION_START = "dev.globalghost.net.START"
        const val ACTION_STOP = "dev.globalghost.net.STOP"
        const val EXTRA_HUB_FP = "hub_fp"
        const val EXTRA_HUB_ADDR = "hub_addr"
        const val EXTRA_DNS = "dns_server"
        const val EXTRA_SEARCH_DOMAIN = "search_domain"
        const val EXTRA_RENDEZVOUS_URL = "rendezvous_url"
        const val EXTRA_INVITE = "invite"
        // G20: first contact must be authenticated by TLS. The old value was
        // http://83.136.248.61:8080/peers?port=55225 — a plain-HTTP fetch from a
        // hardcoded IP. Override with EXTRA_RENDEZVOUS_URL or GHOST_BOOTSTRAP_URL.
        const val DEFAULT_RENDEZVOUS_URL = "https://red-star-512e.papababg02.workers.dev/peers?port=55225"
        @Volatile var isRunning = false
        @Volatile var activePtr: Long = 0L
        @Volatile var currentHubAddr: String = "auto"
        @Volatile var activeDnsDisplay: String = "Auto (Hub 10.66.0.1)"
        @Volatile var discoveredPeersList: List<String> = emptyList()

        fun isVpnActive(context: android.content.Context): Boolean {
            if (isRunning && activePtr != 0L) return true
            try {
                val cm = context.getSystemService(ConnectivityManager::class.java) ?: return false
                val activeNet = cm.activeNetwork ?: return false
                val caps = cm.getNetworkCapabilities(activeNet) ?: return false
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                    return isRunning || activePtr != 0L
                }
            } catch (_: Throwable) {}
            return false
        }

        fun getStats(): LongArray {
            val p = activePtr
            return if (p != 0L) {
                try { GhostCore.stats(p) } catch (_: Throwable) { LongArray(4) }
            } else LongArray(4)
        }

        fun getConnectionPath(): String {
            val p = activePtr
            return if (p != 0L) {
                try { GhostCore.getConnectionPath(p) } catch (_: Throwable) { "Disconnected" }
            } else "Disconnected"
        }

        fun getRttMs(): Long {
            val p = activePtr
            return if (p != 0L) {
                try { GhostCore.getRttMs(p) } catch (_: Throwable) { -1L }
            } else -1L
        }

        fun getHandoverCount(): Long {
            val p = activePtr
            return if (p != 0L) {
                try { GhostCore.getHandoverCount(p) } catch (_: Throwable) { 0L }
            } else 0L
        }

        /**
         * Name and region of the active exit gateway, e.g. `VB-S [DE-FR]` and
         * `Germany · Frankfurt` — never an address (see `ghost::net::directory`).
         */
        fun getActiveExitNodeLabel(): String {
            val p = activePtr
            if (p != 0L) {
                try {
                    val label = GhostCore.getActiveHubLabel(p)
                    if (label.isNotEmpty()) return label
                } catch (_: Throwable) {}
            }
            return "Ad-Shield"
        }

        fun getActiveExitNodeRegion(): String {
            val p = activePtr
            if (p != 0L) {
                try {
                    val region = GhostCore.getActiveHubRegion(p)
                    if (region.isNotEmpty()) return region
                } catch (_: Throwable) {}
            }
            return "Local DNS · No exit hub"
        }

        fun getActiveExitNode(): String {
            val p = activePtr
            if (p != 0L) {
                try {
                    val nativeHub = GhostCore.getActiveHub(p)
                    if (nativeHub.isNotEmpty()) {
                        currentHubAddr = nativeHub
                        return nativeHub
                    } else {
                        currentHubAddr = "adblock"
                        return "Ad-Shield"
                    }
                } catch (_: Throwable) {}
            }
            return if (currentHubAddr.isNotEmpty() && currentHubAddr != "auto" && currentHubAddr != "adblock") currentHubAddr else {
                discoveredPeersList.firstOrNull() ?: "Ad-Shield"
            }
        }

        fun getDiscoveredPeers(): List<String> {
            val p = activePtr
            if (p != 0L) {
                try {
                    val known = GhostCore.getKnownPeers(p)
                        .split(",")
                        .map { it.trim() }
                        .filter { it.isNotEmpty() }
                    discoveredPeersList = known
                } catch (_: Throwable) {}
            }
            return discoveredPeersList
        }

        fun selectExitNode(peerAddr: String, onResult: ((Boolean) -> Unit)? = null) {
            val p = activePtr
            if (p != 0L) {
                Thread {
                    val ok = try {
                        GhostCore.selectHub(p, peerAddr)
                    } catch (_: Throwable) {
                        false
                    }
                    if (ok) {
                        currentHubAddr = peerAddr
                    }
                    onResult?.invoke(ok)
                }.start()
            } else {
                onResult?.invoke(false)
            }
        }

        fun getLocalIpAddress(): String {
            var fallback: String? = null
            try {
                val interfaces = java.net.NetworkInterface.getNetworkInterfaces()
                while (interfaces.hasMoreElements()) {
                    val iface = interfaces.nextElement()
                    val name = iface.name?.lowercase(java.util.Locale.US) ?: ""
                    if (iface.isLoopback || !iface.isUp || iface.isPointToPoint || iface.isVirtual) continue
                    if (name.startsWith("tun") || name.startsWith("ppp") || name.startsWith("ccmni") ||
                        name.startsWith("rmnet") || name.startsWith("dummy") || name.startsWith("clat") ||
                        name.startsWith("v4-")) continue
                    val addrs = iface.inetAddresses
                    while (addrs.hasMoreElements()) {
                        val addr = addrs.nextElement()
                        if (!addr.isLoopbackAddress && addr is java.net.Inet4Address) {
                            val host = addr.hostAddress ?: continue
                            if (host.startsWith("127.") || host.startsWith("169.254.") || host.startsWith("10.66.0.")) continue
                            if (name.startsWith("wlan") || name.startsWith("eth") || name.startsWith("ap") || name.startsWith("rndis")) {
                                return host
                            }
                            if (fallback == null) fallback = host
                        }
                    }
                }
            } catch (_: Throwable) {}
            return fallback ?: "127.0.0.1"
        }

        fun fetchBootstrapPeers(
            network: Network? = null,
            fp: String = "",
            lanIp: String = "",
            baseUrlOverride: String = DEFAULT_RENDEZVOUS_URL
        ): List<String> {
            val baseUrl = baseUrlOverride.trim().ifEmpty { DEFAULT_RENDEZVOUS_URL }
            if (baseUrl.isEmpty()) return emptyList()
            return try {
                val sep = if (baseUrl.contains('?')) '&' else '?'
                val sb = java.lang.StringBuilder(baseUrl)
                var hasQuery = baseUrl.contains('?')
                if (fp.isNotEmpty()) {
                    sb.append(if (hasQuery) '&' else sep).append("id=").append(fp)
                    hasQuery = true
                }
                if (lanIp.isNotEmpty() && lanIp != "127.0.0.1") {
                    sb.append(if (hasQuery) '&' else sep).append("lan=").append(lanIp).append(":55225")
                }
                val url = java.net.URL(sb.toString())
                val conn = (network?.openConnection(url) ?: url.openConnection()) as java.net.HttpURLConnection
                conn.connectTimeout = 4000
                conn.readTimeout = 4000
                conn.requestMethod = "GET"
                conn.setRequestProperty("User-Agent", "Vantablack-Android")
                if (conn.responseCode in 200..299) {
                    val text = conn.inputStream.bufferedReader().readText().trim()
                    val parsed = ArrayList<String>()
                    fun addIfEndpoint(raw: String) {
                        val s = raw.trim()
                        val colon = s.lastIndexOf(':')
                        if (colon > 0 && colon < s.length - 1) {
                            val port = s.substring(colon + 1).toIntOrNull()
                            if (port != null && port in 1..65535) {
                                parsed.add(s)
                            }
                        }
                    }
                    if (text.startsWith("[")) {
                        val arr = org.json.JSONArray(text)
                        for (i in 0 until arr.length()) {
                            val item = arr.opt(i)
                            if (item is String) addIfEndpoint(item)
                            else if (item is org.json.JSONObject) {
                                item.optString("endpoint").takeIf { it.isNotEmpty() }?.let(::addIfEndpoint)
                                item.optString("addr").takeIf { it.isNotEmpty() }?.let(::addIfEndpoint)
                            }
                        }
                    } else if (text.startsWith("{")) {
                        val obj = org.json.JSONObject(text)
                        val arr = obj.optJSONArray("peers") ?: org.json.JSONArray()
                        for (i in 0 until arr.length()) {
                            val item = arr.opt(i)
                            if (item is String) addIfEndpoint(item)
                            else if (item is org.json.JSONObject) {
                                item.optString("endpoint").takeIf { it.isNotEmpty() }?.let(::addIfEndpoint)
                                item.optString("addr").takeIf { it.isNotEmpty() }?.let(::addIfEndpoint)
                            }
                        }
                    }
                    parsed
                } else {
                    emptyList()
                }
            } catch (_: Throwable) {
                emptyList()
            }
        }

        fun triggerScan(onComplete: ((Int) -> Unit)? = null) {
            val p = activePtr
            if (p != 0L) {
                Thread {
                    val mLock = try {
                        val wm = appContext?.getSystemService(Context.WIFI_SERVICE) as? android.net.wifi.WifiManager
                        wm?.createMulticastLock("vantablack_lan_scan")?.apply {
                            setReferenceCounted(false)
                            acquire()
                        }
                    } catch (_: Throwable) { null }
                    try {
                        // 1. Run non-blocking local Wi-Fi LAN discovery with real Wi-Fi IP
                        val lanIp = getLocalIpAddress()
                        try { GhostCore.setLanIp(p, lanIp) } catch (_: Throwable) {}
                        val count = try {
                            GhostCore.scanLan(p)
                        } catch (_: Throwable) {
                            0
                        }

                        // 2. Sync with Cloudflare Worker bootstrap tracker
                        try {
                            val fp = try { GhostCore.getFingerprint(p) } catch (_: Throwable) { "" }
                            val lanIp = getLocalIpAddress()
                            val selfEndpoint = if (lanIp.isNotEmpty() && lanIp != "127.0.0.1") "$lanIp:55225" else ""
                            val peers = fetchBootstrapPeers(null, fp, lanIp)
                            for (peer in peers) {
                                if (peer == selfEndpoint) continue
                                try {
                                    GhostCore.connectPeer(p, peer)
                                } catch (_: Throwable) {}
                            }
                            val active = GhostCore.getActiveHub(p)
                            if (active.isNotEmpty()) currentHubAddr = active
                        } catch (_: Throwable) {}

                        val totalPeers = try { getDiscoveredPeers().size.coerceAtLeast(count) } catch (_: Throwable) { count }
                        onComplete?.invoke(totalPeers)
                    } finally {
                        try { mLock?.release() } catch (_: Throwable) {}
                    }
                }.start()
            } else {
                onComplete?.invoke(0)
            }
        }

        fun exportInviteUri(): String? {
            val p = activePtr
            if (p == 0L) return null
            val lanIp = getLocalIpAddress()
            val ep = if (lanIp.isNotEmpty()) "$lanIp:55225" else "127.0.0.1:55225"
            return try {
                GhostCore.exportInvite(p, ep).takeIf { it.isNotEmpty() }
            } catch (_: Throwable) {
                null
            }
        }

        fun getFingerprint(): String {
            val p = activePtr
            return if (p != 0L) GhostCore.getFingerprint(p) else ""
        }

        fun getPeersCount(): Int {
            val p = activePtr
            return if (p != 0L) GhostCore.getPeersCount(p) else 0
        }
    }
}
