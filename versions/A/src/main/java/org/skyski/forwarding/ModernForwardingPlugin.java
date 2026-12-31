package org.skyski.forwarding;

import com.google.common.net.InetAddresses;
import com.mojang.authlib.properties.Property;
import io.netty.buffer.ByteBuf;
import io.netty.channel.Channel;
import io.netty.channel.ChannelFuture;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;
import io.netty.util.ReferenceCountUtil;
import net.minecraft.network.Connection;
import net.minecraft.network.FriendlyByteBuf;
import net.minecraft.network.protocol.login.ClientboundCustomQueryPacket;
import net.minecraft.network.protocol.login.ServerboundHelloPacket;
import net.minecraft.network.protocol.login.custom.CustomQueryPayload;
import net.minecraft.resources.Identifier;
import net.minecraft.server.network.ServerConnectionListener;
import net.minecraft.server.network.ServerLoginPacketListenerImpl;
import net.minecraft.util.StringUtil;
import org.bukkit.Bukkit;
import org.bukkit.craftbukkit.CraftServer;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.player.AsyncPlayerPreLoginEvent;
import org.bukkit.plugin.java.JavaPlugin;
import org.spigotmc.SpigotConfig;

import java.lang.reflect.Field;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.ScheduledFuture;
import java.util.logging.Level;

/**
 * Targets the Spigot 26.4 server built by BuildTools. No server bytecode is redefined.
 * Intercept the first hello; verify v1 modern forwarding; then use Spigot's existing
 * forwarded-profile and address fields and resume the original hello path.
 */
public final class ModernForwardingPlugin extends JavaPlugin implements Listener {
    private static final String PARENT_HANDLER = "skyski-forwarding-accept";
    private static final String GATE_HANDLER = "skyski-forwarding-login";
    private static final String REPLY_HANDLER = "skyski-forwarding-reply";
    private static final String MESSAGE = "This server requires verified Velocity forwarding.";
    private static final SecureRandom RANDOM = new SecureRandom();

    private byte[] secret;
    private Set<InetAddress> trusted;
    private int timeoutSeconds;
    private volatile boolean ready;
    private final List<Channel> listeners = new ArrayList<>();
    private final ConcurrentHashMap<Key, ArrayDeque<Ticket>> tickets = new ConcurrentHashMap<>();
    private record Key(UUID uuid, String name, InetAddress ip) {}
    private record Ticket(Key key) {}

    @Override
    public void onEnable() {
        try {
            if (!((CraftServer) Bukkit.getServer()).getServer().getServerVersion().equals("26.4")) {
                throw new IllegalStateException("Only Minecraft 26.4 is supported by this build.");
            }
            ServerConnectionListener network = ((CraftServer) Bukkit.getServer()).getServer().getConnection();
            Field channels = ServerConnectionListener.class.getDeclaredField("channels");
            channels.setAccessible(true);
            Object value = channels.get(network);
            if (!(value instanceof List<?> list)) throw new IllegalStateException("Unexpected server listener layout.");
            synchronized (list) {
                for (Object item : list) {
                    if (!(item instanceof ChannelFuture binding)) throw new IllegalStateException("Unexpected listener entry.");
                    listeners.add(binding.channel());
                }
            }
            if (listeners.isEmpty()) throw new IllegalStateException("No bound server listener; load at STARTUP only.");
            if (Bukkit.getOnlineMode() || SpigotConfig.bungee) {
                throw new IllegalStateException("Backend must have online-mode=false and settings.bungeecord=false.");
            }
            saveDefaultConfig();
            String filename = getConfig().getString("secret-file", "forwarding.secret");
            Path data = getDataFolder().toPath().toAbsolutePath().normalize();
            Path file = data.resolve(filename).normalize();
            if (!file.startsWith(data) || !Files.isRegularFile(file) || Files.size(file) > 4096) {
                throw new IllegalStateException("Missing or invalid local secret file. Copy Velocity's forwarding.secret first.");
            }
            // Velocity joins UTF-8 text lines without separators (including any final newline).
            secret = String.join("", Files.readAllLines(file, java.nio.charset.StandardCharsets.UTF_8))
                .getBytes(java.nio.charset.StandardCharsets.UTF_8);
            if (secret.length < 32) throw new IllegalStateException("Use a random secret at least 32 bytes long.");
            Set<InetAddress> configured = new HashSet<>();
            for (String entry : getConfig().getStringList("trusted-proxy-addresses")) {
                configured.add(InetAddresses.forString(entry));
            }
            if (configured.isEmpty()) throw new IllegalStateException("No trusted proxy addresses configured.");
            trusted = Set.copyOf(configured);
            timeoutSeconds = getConfig().getInt("login-timeout-seconds", 8);
            if (timeoutSeconds < 2 || timeoutSeconds > 20) {
                throw new IllegalStateException("Login timeout must be between 2 and 20 seconds.");
            }
            for (Channel parent : listeners) {
                parent.eventLoop().submit(() -> {
                    // The exact Spigot build disables parent auto-read until after plugin enable.
                    // Never attempt an unsafe hot attach after accepting client traffic.
                    if (parent.config().isAutoRead()) throw new IllegalStateException("Listener already accepting connections.");
                    parent.pipeline().addFirst(PARENT_HANDLER, new AcceptGate());
                }).syncUninterruptibly();
            }
            Bukkit.getPluginManager().registerEvents(this, this);
            ready = true;
            getLogger().info("Modern forwarding v1 armed before network acceptance. Unverified logins denied.");
        } catch (Exception | LinkageError error) {
            ready = false;
            getLogger().log(Level.SEVERE, "Forwarding initialization failed. Server will stop rather than accept unverified accounts.", error);
            stopListeners();
            Bukkit.shutdown();
        }
    }

    @Override
    public void onDisable() {
        ready = false;
        stopListeners();
        tickets.clear();
        if (secret != null) java.util.Arrays.fill(secret, (byte) 0);
        // Offline backends must not continue serving if authentication gate is disabled.
        if (!((CraftServer) Bukkit.getServer()).getServer().isStopped()) {
            Bukkit.shutdown();
        }
    }

    private void stopListeners() {
        for (Channel parent : listeners) parent.close();
    }

    @EventHandler(priority = EventPriority.HIGHEST)
    public void preLogin(AsyncPlayerPreLoginEvent event) {
        Key key = new Key(event.getUniqueId(), event.getName(), event.getAddress());
        boolean[] allowed = {false};
        tickets.computeIfPresent(key, (ignored, pending) -> {
            allowed[0] = pending.pollFirst() != null;
            return pending.isEmpty() ? null : pending;
        });
        if (!ready || !allowed[0]) {
            event.disallow(AsyncPlayerPreLoginEvent.Result.KICK_OTHER, MESSAGE);
        }
    }

    private Ticket addTicket(ForwardingData.Profile profile) {
        Ticket ticket = new Ticket(new Key(profile.uuid(), profile.name(), profile.address()));
        tickets.compute(ticket.key(), (key, pending) -> {
            if (pending == null) pending = new ArrayDeque<>();
            pending.addLast(ticket);
            return pending;
        });
        return ticket;
    }
    private void removeTicket(Ticket ticket) {
        if (ticket == null) return;
        tickets.computeIfPresent(ticket.key(), (key, pending) -> {
            // Remove by identity, not equality: simultaneous connections can have identical keys.
            pending.removeIf(candidate -> candidate == ticket);
            return pending.isEmpty() ? null : pending;
        });
    }

    private final class AcceptGate extends ChannelInboundHandlerAdapter {
        @Override
        public void channelRead(ChannelHandlerContext ctx, Object message) {
            if (!(message instanceof Channel child)) {
                ctx.fireChannelRead(message);
                return;
            }
            if (!ready) { child.close(); return; }
            try {
                // Added before ServerBootstrap's child initializer. Channel activation happens
                // after all initializers finish, before the first client network read.
                child.pipeline().addFirst("skyski-forwarding-install", new ChannelInboundHandlerAdapter() {
                    @Override public void channelActive(ChannelHandlerContext childCtx) {
                        try {
                            if (!ready || !(child.pipeline().get("packet_handler") instanceof Connection connection)) {
                                child.close();
                                return;
                            }
                            child.pipeline().addBefore("packet_handler", GATE_HANDLER, new LoginGate(connection));
                            childCtx.fireChannelActive();
                            child.pipeline().remove(this);
                        } catch (Exception | LinkageError ex) {
                            child.close();
                            getLogger().log(Level.SEVERE, "Could not install forwarding gate; connection closed.", ex);
                        }
                    }
                });
                ctx.fireChannelRead(message);
            } catch (Exception | LinkageError error) {
                child.close();
                getLogger().log(Level.SEVERE, "Could not arm child connection; connection closed.", error);
            }
        }
    }

    private final class LoginGate extends ChannelInboundHandlerAdapter {
        private final Connection connection;
        private ServerboundHelloPacket hello;
        private int transaction;
        private boolean verified;
        private boolean failed;
        private ScheduledFuture<?> timeout;
        private Ticket ticket;

        LoginGate(Connection connection) { this.connection = connection; }

        @Override
        public void channelRead(ChannelHandlerContext ctx, Object message) {
            if (!(message instanceof ServerboundHelloPacket packet)) {
                ctx.fireChannelRead(message);
                return;
            }
            if (!ready || verified || hello != null || failed
                || !(connection.getPacketListener() instanceof ServerLoginPacketListenerImpl)
                || !(ctx.channel().remoteAddress() instanceof InetSocketAddress remote)
                || !trusted.contains(remote.getAddress())
                || !StringUtil.isValidPlayerName(packet.name()) || packet.name().isEmpty()) {
                ReferenceCountUtil.release(message);
                reject(ctx, "untrusted or unexpected login hello");
                return;
            }
            try {
                hello = packet;  // record; not a reference-counted buffer
                transaction = RANDOM.nextInt(Integer.MAX_VALUE);
                // Spigot's decoder discards the unknown custom query payload. Capture its
                // raw framed login packet first and remove this handler after verification.
                if (ctx.pipeline().get("decoder") == null) {
                    throw new IllegalStateException("Login packet decoder unavailable.");
                }
                ctx.pipeline().addBefore("decoder", REPLY_HANDLER, new ChannelInboundHandlerAdapter() {
                    @Override public void channelRead(ChannelHandlerContext rawCtx, Object raw) {
                        handleReply(ctx, rawCtx, raw);
                    }
                });
                timeout = ctx.executor().schedule(() -> reject(ctx, "forwarding reply timeout"),
                    timeoutSeconds, TimeUnit.SECONDS);
                connection.send(new ClientboundCustomQueryPacket(transaction, new CustomQueryPayload() {
                    @Override public Identifier id() {
                        return Identifier.fromNamespaceAndPath("velocity", "player_info");
                    }
                    @Override public void write(FriendlyByteBuf out) {
                        out.writeByte(ForwardingData.VERSION);
                    }
                }));
            } catch (Exception | LinkageError error) {
                reject(ctx, "unable to request forwarding");
            }
        }

        private void handleReply(ChannelHandlerContext gateCtx, ChannelHandlerContext rawCtx, Object raw) {
            try {
                if (!ready || verified || failed || hello == null || !(raw instanceof ByteBuf frame)
                    || frame.readableBytes() > ForwardingData.MAX_PACKET + 16) {
                    throw new ForwardingData.Invalid("unexpected or oversized login reply");
                }
                byte[] bytes = new byte[frame.readableBytes()];
                frame.getBytes(frame.readerIndex(), bytes);
                ForwardingData.Reader reader = new ForwardingData.Reader(ByteBuffer.wrap(bytes));
                // Exact Spigot 26.4 LoginProtocols registration: CUSTOM_QUERY_ANSWER = 0x02.
                if (reader.varInt() != 2 || reader.varInt() != transaction || !reader.booleanValue()) {
                    throw new ForwardingData.Invalid("missing or mismatched query response");
                }
                ForwardingData.Profile profile = ForwardingData.decode(secret, reader.remaining());
                if (!profile.name().equals(hello.name()) || !StringUtil.isValidPlayerName(profile.name())) {
                    throw new ForwardingData.Invalid("signed profile name differs from hello");
                }
                if (!(connection.getPacketListener() instanceof ServerLoginPacketListenerImpl)
                    || !(connection.getRemoteAddress() instanceof InetSocketAddress peer)) {
                    throw new ForwardingData.Invalid("login phase changed");
                }
                Property[] properties = profile.properties().stream()
                    .map(p -> new Property(p.name(), p.value(), p.signature()))
                    .toArray(Property[]::new);

                // Resume vanilla/Spigot's normal authentication lifecycle: pre-login events,
                // canPlayerLogin, duplicate handling, player creation, config, and play.
                // Do not use the unauthenticated UUID in the original hello.
                connection.address = new InetSocketAddress(profile.address(), peer.getPort());
                connection.spoofedUUID = profile.uuid();
                connection.spoofedProfile = properties;
                ticket = addTicket(profile);
                verified = true;
                if (timeout != null) timeout.cancel(false);
                rawCtx.pipeline().remove(REPLY_HANDLER);
                ServerboundHelloPacket original = hello;
                hello = null;
                getLogger().fine("Verified forwarding for " + profile.name() + ".");
                gateCtx.fireChannelRead(original);
            } catch (Exception | LinkageError error) {
                reject(gateCtx, error instanceof ForwardingData.Invalid ? error.getMessage() : "invalid forwarding reply");
            } finally {
                ReferenceCountUtil.release(raw);
            }
        }

        private void reject(ChannelHandlerContext ctx, String reason) {
            if (failed) return;
            failed = true;
            if (timeout != null) timeout.cancel(false);
            removeTicket(ticket);
            // Don't log HMACs, secret values, or untrusted packet contents.
            getLogger().fine("Rejected login: " + reason);
            try {
                if (connection.getPacketListener() instanceof ServerLoginPacketListenerImpl login) {
                    login.disconnect(MESSAGE);
                }
            } catch (Exception ignored) {
                // Ensure the connection closes even when a disconnect packet cannot be sent.
            } finally {
                ctx.close();
            }
        }

        @Override
        public void channelInactive(ChannelHandlerContext ctx) {
            if (timeout != null) timeout.cancel(false);
            removeTicket(ticket);
            ctx.fireChannelInactive();
        }
        @Override
        public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
            if (!verified) reject(ctx, "network exception during forwarding");
            else ctx.fireExceptionCaught(cause);
        }
    }
}
