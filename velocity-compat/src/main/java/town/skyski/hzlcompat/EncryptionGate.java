// SPDX-License-Identifier: AGPL-3.0-only
package town.skyski.hzlcompat;

import com.velocitypowered.proxy.connection.MinecraftConnection;
import com.velocitypowered.proxy.crypto.SessionKeyExchange;
import com.velocitypowered.proxy.network.Connections;
import com.velocitypowered.proxy.protocol.StateRegistry;
import com.velocitypowered.proxy.protocol.packet.*;
import io.netty.channel.*;
import io.netty.util.ReferenceCountUtil;
import io.netty.util.concurrent.ScheduledFuture;
import org.slf4j.Logger;
import java.security.*;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.concurrent.TimeUnit;

final class EncryptionGate extends ChannelDuplexHandler {
    private enum Stage { WAIT_REQUEST, WAIT_RESPONSE, WAIT_OPTIONS, HANDED_OFF, CLOSED }
    private static final SecureRandom RANDOM=new SecureRandom();
    private final MinecraftConnection mc;
    private final Object hzl;
    private final CompatPlugin.Hook hook;
    private final String username;
    private final Logger log;
    private Stage stage=Stage.WAIT_REQUEST;
    private KeyPair exchange;
    private long salt;
    private boolean authenticate;
    private SessionKeyExchange.SessionKeys keys;
    private ScheduledFuture<?> deadline;
    private int announcedCompression=-1;
    private int deferCompression=-1;

    EncryptionGate(MinecraftConnection mc,Object hzl,CompatPlugin.Hook hook,String username,Logger log){
        this.mc=mc; this.hzl=hzl; this.hook=hook; this.username=username;this.log=log;
    }
    @Override public void handlerAdded(ChannelHandlerContext ctx){
        deadline=ctx.executor().schedule(()->{
            if(stage!=Stage.HANDED_OFF&&stage!=Stage.CLOSED)reject(ctx,"handshake timeout");
        },12,TimeUnit.SECONDS);
    }
    @Override public void write(ChannelHandlerContext ctx,Object msg,ChannelPromise promise){
        if(!(msg instanceof EncryptionRequestPacket request)){
            try{
                if(stage==Stage.HANDED_OFF && mc.getState()==StateRegistry.LOGIN){
                    if(msg instanceof SetCompressionPacket compression){
                        if(announcedCompression>=0 || compression.getThreshold()<0
                            || ctx.pipeline().get(Connections.COMPRESSION_DECODER)!=null)
                            throw new GeneralSecurityException("unexpected compression announcement");
                        announcedCompression=compression.getThreshold();
                    }else if(msg instanceof ServerLoginSuccessPacket success && announcedCompression>=0){
                        boolean installed=ctx.pipeline().get(Connections.COMPRESSION_ENCODER)!=null
                            && ctx.pipeline().get(Connections.COMPRESSION_DECODER)!=null;
                        boolean nativeFlag=(success.getOptions()&2)!=0;
                        if(installed&&!nativeFlag){
                            // Audited RC enables legacy compression immediately after SetCompression.
                            // Restore uncompressed encrypted LOGIN until the 26.4 success ACK.
                            mc.setCompressionThreshold(-1);
                            if(ctx.pipeline().get(Connections.COMPRESSION_ENCODER)!=null
                                ||ctx.pipeline().get(Connections.COMPRESSION_DECODER)!=null)
                                throw new GeneralSecurityException("compression still present");
                            deferCompression=announcedCompression;
                            success.setOptions((byte)(success.getOptions()|2));
                            deadline=ctx.executor().schedule(()->{
                                if(deferCompression>=0)reject(ctx,"compression ACK timeout");
                            },12,TimeUnit.SECONDS);
                        }else if(installed||!nativeFlag){
                            throw new GeneralSecurityException("unexpected compression state");
                        }
                        announcedCompression=-1;
                    }else if(announcedCompression>=0){
                        throw new GeneralSecurityException("unexpected packet during compression negotiation");
                    }
                }
                ctx.write(msg,promise);return;
            }catch(Exception|LinkageError ex){
                ReferenceCountUtil.release(msg);
                promise.tryFailure(new IllegalStateException("compression negotiation rejected"));
                reject(ctx,"invalid compression negotiation");return;
            }
        }
        try{
            if(stage!=Stage.WAIT_REQUEST || mc.getState()!=StateRegistry.LOGIN || hook.state.getInt(hzl)!=1)
                throw new GeneralSecurityException("unexpected request");
            // Only adapt the exact obsolete RSA request. Preserve HZL's chosen mode.
            if(!(KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(request.getPublicKey())) instanceof RSAPublicKey))
                throw new GeneralSecurityException("unexpected request key");
            authenticate=hook.requestAuth.getBoolean(request);
            if(authenticate!=hook.online.getBoolean(hzl))
                throw new GeneralSecurityException("authentication mode mismatch");
            exchange=SessionKeyExchange.generateKeyPair(RANDOM); salt=RANDOM.nextLong();
            EncryptionRequestPacket next=new EncryptionRequestPacket();
            next.setServerId("server");next.setSalt(salt);next.setPublicKey(exchange.getPublic().getEncoded());
            hook.requestAuth.setBoolean(next,authenticate);
            stage=Stage.WAIT_RESPONSE;
            ctx.write(next,promise);
        }catch(Exception|LinkageError e){
            ReferenceCountUtil.release(msg);
            promise.tryFailure(new IllegalStateException("26.4 encryption request rejected"));
            reject(ctx,"invalid request");
        }
    }
    @Override public void channelRead(ChannelHandlerContext ctx,Object msg) {
        try {
            if(stage==Stage.CLOSED){ReferenceCountUtil.release(msg);return;}
            if(stage==Stage.HANDED_OFF){
                if(deferCompression>=0){
                    if(!(msg instanceof LoginAcknowledgedPacket) || mc.getState()!=StateRegistry.LOGIN)
                        throw new GeneralSecurityException("unexpected compression acknowledgment");
                    int threshold=deferCompression;deferCompression=-1;
                    mc.setCompressionThreshold(threshold);
                    if(deadline!=null)deadline.cancel(false);
                    log.info("26.4 compression negotiated at login acknowledgment.");
                }
                if(msg instanceof EncryptionResponsePacket || msg instanceof ServerboundOptionsAppliedPacket && mc.getState()==StateRegistry.LOGIN && ctx.pipeline().get("h2l_login_handler")!=null){
                    ReferenceCountUtil.release(msg);reject(ctx,"duplicate handshake");return;
                }
                ctx.fireChannelRead(msg);
                if(ctx.pipeline().get("h2l_login_handler")==null && ctx.pipeline().context(this)!=null)ctx.pipeline().remove(this);
                return;
            }
            if(stage==Stage.WAIT_RESPONSE && msg instanceof EncryptionResponsePacket packet){
                if(mc.getState()!=StateRegistry.LOGIN || hook.state.getInt(hzl)!=2
                    || hook.online.getBoolean(hzl)!=authenticate || exchange==null
                    || !(hook.login.get(hzl) instanceof ServerLoginPacket hello)
                    || !username.equals(hello.getUsername()))throw new GeneralSecurityException("state mismatch");
                keys=SessionKeyExchange.deriveServerSide(exchange,"server",
                    SessionKeyExchange.parsePublicKey(packet.getPublicKey()),username,778,salt,authenticate);
                exchange=null;
                if(packet.getSignature()==null || !MessageDigest.isEqual(keys.integrityDigest(),packet.getSignature()))
                    throw new GeneralSecurityException("signature mismatch");
                // In 26.4 encryption begins only after the client's options acknowledgment.
                stage=Stage.WAIT_OPTIONS;
                ctx.writeAndFlush(new ClientboundApplyOptionsPacket((byte)1)).addListener(f->{if(!f.isSuccess())reject(ctx,"options write failed");});
                ReferenceCountUtil.release(msg);
                return;
            }
            if(stage==Stage.WAIT_OPTIONS && msg instanceof ServerboundOptionsAppliedPacket){
                if(keys==null||hook.state.getInt(hzl)!=2||hook.online.getBoolean(hzl)!=authenticate
                    || ctx.pipeline().get(Connections.CIPHER_DECODER)!=null||ctx.pipeline().get(Connections.CIPHER_ENCODER)!=null)
                    throw new GeneralSecurityException("options state mismatch");
                SessionKeyExchange.SessionKeys verified=keys;keys=null;
                mc.enableEncryption(verified);
                if(ctx.pipeline().get(Connections.CIPHER_DECODER)==null || ctx.pipeline().get(Connections.CIPHER_ENCODER)==null)
                    throw new GeneralSecurityException("encryption not installed");
                hook.state.setInt(hzl,3);
                stage=Stage.HANDED_OFF;
                if(deadline!=null)deadline.cancel(false);
                // false suppresses only the legacy duplicate AES installation. HZL's
                // onlineMode field is unchanged; its OpenStartAuthEvent, profile selection,
                // waiting area, and credential handlers still run normally.
                hook.resume.invoke(hzl,false,verified.serverId(),null);
                log.info("26.4 X25519 transport verified; continuing original HZL authentication.");
                ReferenceCountUtil.release(msg);
                return;
            }
            // No unrelated/pipelined packet may cross the adapter before the verified handoff.
            ReferenceCountUtil.release(msg);reject(ctx,"unexpected packet during exchange");
        }catch(Exception|LinkageError e){
            ReferenceCountUtil.release(msg);reject(ctx,"invalid encryption exchange");
        }
    }
    private void reject(ChannelHandlerContext ctx,String reason){
        if(stage!=Stage.CLOSED){
            stage=Stage.CLOSED;exchange=null;keys=null;deferCompression=-1;announcedCompression=-1;
            if(deadline!=null)deadline.cancel(false);
            log.warn("26.4 encryption gate closed connection: {}",reason);
            ctx.close();
        }
    }
    @Override public void channelInactive(ChannelHandlerContext ctx){
        stage=Stage.CLOSED; exchange=null; keys=null;
        if(deadline!=null)deadline.cancel(false);
        ctx.fireChannelInactive();
    }
    @Override public void handlerRemoved(ChannelHandlerContext ctx){
        if(deadline!=null)deadline.cancel(false);
        if((stage!=Stage.HANDED_OFF&&stage!=Stage.CLOSED)||deferCompression>=0)reject(ctx,"premature gate removal");
    }
}
