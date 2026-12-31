package town.skyski.forwarding;

import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import io.netty.channel.*;
import io.netty.util.ReferenceCountUtil;
import org.bukkit.Bukkit;
import org.bukkit.plugin.java.JavaPlugin;

import java.lang.reflect.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.SecureRandom;
import java.util.*;
import java.util.concurrent.*;
import java.util.logging.Level;

/** Experimental adapter; must be tested against the exact Spigot build before deployment. */
public final class BridgePlugin extends JavaPlugin {
    private static final String PARENT = "skyski-modern-parent";
    private static final String GATE = "skyski-modern-gate";
    private final List<Channel> listeners = new ArrayList<>();
    private final Set<Channel> accepted = ConcurrentHashMap.newKeySet();
    private volatile boolean ready;
    private byte[] secret;
    private final SecureRandom random = new SecureRandom();

    @Override public void onEnable() {
        try {
            saveDefaultConfig();
            // Refuse arbitrary versions, public binds and authentication configurations.
            if (!Bukkit.getBukkitVersion().startsWith("26.4-"))
                throw new IllegalStateException("Only exact Spigot 26.4 is permitted");
            if (!"127.0.0.1".equals(getServer().getIp()) || getServer().getOnlineMode())
                throw new IllegalStateException("Set server-ip=127.0.0.1 and online-mode=false in isolated TEST backend");
            if (!getServer().spigot().getConfig().getBoolean("settings.bungeecord"))
                throw new IllegalStateException("Spigot internal BungeeCord forwarding must be enabled");
            Properties props = new Properties();
            try (var reader = Files.newBufferedReader(Path.of("server.properties"), StandardCharsets.UTF_8)) {
                props.load(reader);
            }
            if (!"false".equalsIgnoreCase(props.getProperty("enforce-secure-profile")))
                throw new IllegalStateException("enforce-secure-profile=false required for mixed authentication test");
            if (!getConfig().getBoolean("experimental-test-only"))
                throw new IllegalStateException("Prototype is not certified; enable explicitly only in isolated test");
            Path secretFile = getDataFolder().toPath().resolve("forwarding.secret");
            if (Files.size(secretFile)>1024) throw new IllegalStateException("Secret file too large");
            secret = String.join("", Files.readAllLines(secretFile, StandardCharsets.UTF_8)).getBytes(StandardCharsets.UTF_8);
            if (secret.length < 32 || secret.length > 1024)
                throw new IllegalStateException("Use a random shared secret of at least 32 bytes");
            List<Channel> channels = findListeners();
            listeners.addAll(channels);
            // The event loop is used so no accept event can interleave with a parent handler update.
            for (Channel listener : listeners) {
                listener.eventLoop().submit(() -> {
                    if (!listener.isActive() || listener.pipeline().get(PARENT) != null)
                        throw new IllegalStateException("Unexpected listening channel state");
                    listener.pipeline().addFirst(PARENT, new Acceptor());
                }).get(5, TimeUnit.SECONDS);
            }
            ready = true;
            getLogger().warning("EXPERIMENTAL login bridge active. NOT APPROVED FOR PRODUCTION.");
        } catch (Exception ex) {
            // Don't continue an offline-mode backend with an incomplete hook.
            getLogger().log(Level.SEVERE, "Bridge initialization failed; stopping backend.", ex);
            stopNetwork();
            getServer().shutdown();
        }
    }

    private List<Channel> findListeners() throws ReflectiveOperationException {
        Object server = getServer().getClass().getMethod("getServer").invoke(getServer());
        Object network = null;
        for (Class<?> c=server.getClass(); c!=null; c=c.getSuperclass()) {
            for (Method m : c.getDeclaredMethods()) {
                String type=m.getReturnType().getSimpleName();
                if (!Modifier.isStatic(m.getModifiers()) && m.getParameterCount()==0 &&
                    (type.equals("ServerConnectionListener") || type.equals("ServerConnection"))) {
                    m.setAccessible(true);
                    Object found=m.invoke(server);
                    if (found!=null && network!=null && found!=network) throw new IllegalStateException("Ambiguous server network object");
                    if (found!=null) network=found;
                }
            }
        }
        if (network==null) throw new IllegalStateException("Server network object not found");
        Set<Channel> result=Collections.newSetFromMap(new IdentityHashMap<>());
        for (Class<?> c=network.getClass(); c!=null; c=c.getSuperclass()) {
            for (Field f:c.getDeclaredFields()) {
                if (Modifier.isStatic(f.getModifiers()) || !List.class.isAssignableFrom(f.getType())) continue;
                f.setAccessible(true);
                Object value=f.get(network);
                if (!(value instanceof List<?> list)) continue;
                synchronized (list) {
                    for (Object x:list) {
                        if (!(x instanceof ChannelFuture future)) continue;
                        Channel ch=future.channel();
                        if (!(ch instanceof ServerChannel)) continue;
                        if (!(ch.localAddress() instanceof InetSocketAddress addr) ||
                            addr.getAddress()==null || !"127.0.0.1".equals(addr.getAddress().getHostAddress()) ||
                            addr.getPort()!=getServer().getPort()) {
                            throw new IllegalStateException("Unexpected backend listener; refusing partial coverage");
                        }
                        result.add(ch);
                    }
                }
            }
        }
        if (result.size()!=1) throw new IllegalStateException("Expected exactly one bound TCP listener, found "+result.size());
        return List.copyOf(result);
    }

    private final class Acceptor extends ChannelInboundHandlerAdapter {
        @Override public void channelRead(ChannelHandlerContext ctx, Object msg) {
            if (!(msg instanceof Channel child)) {
                ReferenceCountUtil.release(msg);
                ctx.close();
                return;
            }
            if (!ready || !(child.remoteAddress() instanceof InetSocketAddress addr)
                || addr.getAddress()==null || !addr.getAddress().isLoopbackAddress()) {
                child.close();
                return;
            }
            try {
                // Before Netty's ServerBootstrapAcceptor installs the Minecraft child initializer.
                if (child.isRegistered() || child.pipeline().get(GATE)!=null)
                    throw new IllegalStateException("Unexpected initialized child");
                accepted.add(child);
                child.closeFuture().addListener(f -> accepted.remove(child));
                child.pipeline().addFirst(GATE, new GateHandler(new LoginGate(secret, random.nextInt(Integer.MAX_VALUE))));
                ctx.fireChannelRead(child);
            } catch (Exception ex) {
                child.close();
                getLogger().log(Level.SEVERE, "Cannot protect accepted connection; stopping backend.", ex);
                stopNetwork();
                getServer().shutdown();
            }
        }
    }

    private static final class GateHandler extends ChannelInboundHandlerAdapter {
        private final LoginGate gate;
        private ScheduledFuture<?> timeout;
        GateHandler(LoginGate gate) { this.gate=gate; }
        @Override public void channelActive(ChannelHandlerContext ctx) {
            timeout=ctx.executor().schedule(() -> ctx.close(), 10, TimeUnit.SECONDS);
            ctx.fireChannelActive();
        }
        @Override public void channelRead(ChannelHandlerContext ctx, Object msg) {
            if (!(msg instanceof ByteBuf b)) {
                ReferenceCountUtil.release(msg);
                ctx.close();
                return;
            }
            try {
                if (ctx.pipeline().firstContext()!=ctx || b.readableBytes()>LoginGate.MAX_PENDING) {
                    ctx.close(); return;
                }
                byte[] input=new byte[b.readableBytes()];
                b.readBytes(input);
                LoginGate.Result r=gate.feed(input);
                switch(r.kind()) {
                    case WAIT -> {}
                    case QUERY -> ctx.writeAndFlush(Unpooled.wrappedBuffer(r.bytes()))
                            .addListener(ChannelFutureListener.CLOSE_ON_FAILURE);
                    case REJECT -> ctx.close();
                    case PASS -> {
                        if (timeout!=null) timeout.cancel(false);
                        // The replacement stream enters the original vanilla frame decoder.
                        ctx.pipeline().remove(this);
                        ctx.pipeline().fireChannelRead(Unpooled.wrappedBuffer(r.bytes()));
                    }
                }
            } catch (RuntimeException ex) {
                ctx.close();
            } finally { b.release(); }
        }
        @Override public void channelInactive(ChannelHandlerContext ctx) {
            if(timeout!=null) timeout.cancel(false);
            ctx.fireChannelInactive();
        }
        @Override public void handlerRemoved(ChannelHandlerContext ctx) {
            if(timeout!=null) timeout.cancel(false);
        }
        @Override public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) { ctx.close(); }
    }

    private void stopNetwork() {
        ready=false;
        // Closing the listener is safer than unhooking and leaving legacy forwarding accessible.
        for (Channel ch:listeners) ch.close();
        for (Channel ch:accepted) ch.close();
    }
    @Override public void onDisable() {
        stopNetwork();
        if (secret!=null) Arrays.fill(secret,(byte)0);
    }
}
