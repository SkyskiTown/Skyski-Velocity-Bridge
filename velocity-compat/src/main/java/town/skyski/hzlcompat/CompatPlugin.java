// SPDX-License-Identifier: AGPL-3.0-only
package town.skyski.hzlcompat;

import com.google.inject.Inject;
import com.velocitypowered.api.event.*;
import com.velocitypowered.api.event.proxy.ProxyInitializeEvent;
import com.velocitypowered.api.event.connection.PreLoginEvent;
import com.velocitypowered.proxy.connection.client.LoginInboundConnection;
import com.velocitypowered.api.proxy.ProxyServer;
import com.velocitypowered.proxy.VelocityServer;
import com.velocitypowered.proxy.connection.MinecraftConnection;
import com.velocitypowered.proxy.network.Connections;
import com.velocitypowered.proxy.protocol.StateRegistry;
import com.velocitypowered.proxy.protocol.packet.*;
import io.netty.channel.*;
import net.kyori.adventure.text.Component;
import org.slf4j.Logger;
import java.io.InputStream;
import java.lang.reflect.*;
import java.nio.file.*;
import java.security.*;
import java.util.HexFormat;

/**
 * Experimental compatibility plugin. No replacement HZL/Velocity classes, no identity
 * changes, no user/credential handling. Only the exact audited binaries may run.
 */
public final class CompatPlugin {
    private static final String VELOCITY_SHA="14b79bd5d7fb75217d5933ba5582e41b4dcaf67a16e428c6969970430a214b7d";
    private static final String HZL_SHA="3f023e766bb1dc44e8389adf8af043ea1fd5a6d9d31af6495296a1966a3eeaf0";
    private static final String HZL_HANDLER="h2l_login_handler";
    private static final String GATE="skyski_hzl_778_encryption";
    private final ProxyServer proxy;
    private final Logger log;

    @Inject public CompatPlugin(ProxyServer proxy, Logger log) { this.proxy=proxy; this.log=log; }

    @Subscribe(priority=-100)
    public void initialize(ProxyInitializeEvent ignored) {
        try {
            Object hzl=proxy.getPluginManager().getPlugin("hyperzonelogin").orElseThrow().getInstance().orElseThrow();
            requireHash(VelocityServer.class, VELOCITY_SHA);
            requireHash(hzl.getClass(), HZL_SHA);
            ClassLoader loader=hzl.getClass().getClassLoader();
            Class<?> pre=Class.forName("icu.h2l.api.event.connection.OpenPreLoginEvent", false, loader);
            Class<?> handler=Class.forName("icu.h2l.login.inject.network.netty.NettyLoginSessionHandler", false, loader);
            Hook hook=new Hook(handler);
            // Refuse a partially initialized HZL and deny 26.4 native login
            // if its injection is missing. This does not decide authentication.
            Object channels=hzl.getClass().getMethod("getCredentialChannelRegistry").invoke(hzl);
            Object adapter=hzl.getClass().getMethod("getServerAdapter").invoke(hzl);
            if(channels==null || adapter==null
               || !Boolean.TRUE.equals(loader.loadClass("icu.h2l.api.vServer.HyperZoneVServerAdapter").getMethod("isEnabled").invoke(adapter)))
                throw new IllegalStateException("HZL authentication adapter unavailable");
            Method delegated=LoginInboundConnection.class.getDeclaredMethod("delegatedConnection");
            delegated.setAccessible(true);
            proxy.getEventManager().register(this,PreLoginEvent.class,Short.MIN_VALUE,e->{
                if(e.getConnection().getProtocolVersion().getProtocol()!=778 || !e.getResult().isAllowed())return;
                try{
                    MinecraftConnection mc=(MinecraftConnection)delegated.invoke(e.getConnection());
                    Object active=mc.getChannel().pipeline().get(HZL_HANDLER);
                    if(!hook.type.isInstance(active)||hook.state.getInt(active)!=1)
                        throw new IllegalStateException("HZL login interceptor absent");
                }catch(Exception|LinkageError ex){
                    e.setResult(PreLoginEvent.PreLoginComponentResult.denied(Component.text("HZL authentication unavailable.")));
                    log.warn("Denied 26.4 login without the expected HZL entry gate.");
                }
            });
            Method getChannel=pre.getMethod("getChannel");
            Method getName=pre.getMethod("getUserName");
            register(pre,hook,getChannel,getName);
            log.warn("Experimental 26.4 HZL encryption compatibility armed for audited inputs only; not production approved.");
        } catch (Exception | LinkageError e) {
            log.error("Cannot safely arm HZL compatibility; stopping proxy.",e);
            proxy.shutdown(Component.text("Experimental HZL compatibility initialization failed."));
        }
    }

    private static void requireHash(Class<?> type,String expected) throws Exception {
        Path path=Path.of(type.getProtectionDomain().getCodeSource().getLocation().toURI());
        if(!Files.isRegularFile(path))throw new IllegalStateException("Expected a pinned release JAR");
        var md=MessageDigest.getInstance("SHA-256");
        try(InputStream in=Files.newInputStream(path)){
            byte[] buffer=new byte[65536]; int n;
            while((n=in.read(buffer))!=-1) md.update(buffer,0,n);
        }
        if(!HexFormat.of().formatHex(md.digest()).equals(expected))
            throw new IllegalStateException("Unsupported release JAR checksum");
    }

    private <E> void register(Class<E> event, Hook hook,Method getChannel,Method getName){
        // Continuation guarantees attachment on the event loop before HZL emits its request.
        proxy.getEventManager().register(this,event,Short.MIN_VALUE,new EventHandler<E>(){
            @Override public void execute(E ignored){throw new IllegalStateException("Expected continuation");}
            @Override public EventTask executeAsync(E e){
                return EventTask.withContinuation(c->{
                    Channel ch=null;
                    try{
                        ch=(Channel)getChannel.invoke(e);
                        String username=(String)getName.invoke(e);
                        final Channel channel=ch;
                        Runnable install=()->{
                            try{
                                if(!channel.isActive()) return;
                                MinecraftConnection mc=(MinecraftConnection)channel.pipeline().get(Connections.HANDLER);
                                if(mc==null)throw new IllegalStateException("No connection handler");
                                if(mc.getProtocolVersion().getProtocol()!=778)return;
                                Object h=channel.pipeline().get(HZL_HANDLER);
                                if(!hook.type.isInstance(h) || channel.pipeline().get(GATE)!=null
                                    || mc.getState()!=StateRegistry.LOGIN || hook.state.getInt(h)!=1)
                                    throw new IllegalStateException("Unexpected HZL pre-login state");
                                channel.pipeline().addBefore(HZL_HANDLER,GATE,new EncryptionGate(mc,h,hook,username,log));
                            }catch(Exception|LinkageError ex){
                                log.warn("26.4 compatibility rejected unexpected pre-login state ({})",ex.getClass().getSimpleName());
                                channel.close();
                            }finally{c.resume();}
                        };
                        if(channel.eventLoop().inEventLoop())install.run(); else channel.eventLoop().execute(install);
                    }catch(Exception|LinkageError ex){
                        if(ch!=null)ch.close();
                        log.warn("Could not attach 26.4 compatibility gate");
                        c.resumeWithException(ex);
                    }
                });
            }
        });
    }

    static final class Hook {
        final Class<?> type;
        final Field state, login, online, requestAuth;
        final Method resume;
        Hook(Class<?> type)throws ReflectiveOperationException {
            this.type=type;
            state=field(type,"cState",int.class);
            login=field(type,"login",ServerLoginPacket.class);
            online=field(type,"onlineMode",boolean.class);
            requestAuth=field(EncryptionRequestPacket.class,"shouldAuthenticate",boolean.class);
            resume=type.getDeclaredMethod("doLogin",boolean.class,String.class,byte[].class);
            resume.setAccessible(true);
            if(resume.getReturnType()!=void.class)throw new NoSuchMethodException("Unexpected continuation");
        }
        private static Field field(Class<?> type,String name,Class<?> expected)throws ReflectiveOperationException{
            Field f=type.getDeclaredField(name);
            if(f.getType()!=expected)throw new NoSuchFieldException(name);
            f.setAccessible(true);return f;
        }
    }
}
