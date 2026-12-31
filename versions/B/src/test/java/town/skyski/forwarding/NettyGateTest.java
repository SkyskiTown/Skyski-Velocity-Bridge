package town.skyski.forwarding;

import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import io.netty.channel.ChannelHandler;
import io.netty.channel.embedded.EmbeddedChannel;
import java.lang.reflect.Constructor;
import java.util.Arrays;
import java.util.UUID;
import static town.skyski.forwarding.LoginGate.*;
import static town.skyski.forwarding.LoginGateTest.*;

/** Exercises the compiled plugin's real GateHandler using Netty from the actual Spigot jar. */
public final class NettyGateTest {
    private static EmbeddedChannel gate() throws Exception {
        Constructor<?> c=Class.forName("town.skyski.forwarding.BridgePlugin$GateHandler").getDeclaredConstructor(LoginGate.class);
        c.setAccessible(true);
        EmbeddedChannel channel=new EmbeddedChannel((ChannelHandler)c.newInstance(new LoginGate(KEY,TX)));
        if(channel.pipeline().names().stream().noneMatch(n->n.contains("GateHandler"))) throw new AssertionError("handler not installed");
        return channel;
    }
    static byte[] bytes(ByteBuf b) {
        if(b==null)throw new AssertionError("missing Netty ByteBuf");
        try {byte[] data=new byte[b.readableBytes()];b.readBytes(data);return data;}finally{b.release();}
    }
    static void checkNetty(boolean yes,String label) {
        if(!yes)throw new AssertionError(label);
        System.out.println("PASS actual Netty "+label);
    }
    private static void open(EmbeddedChannel ch){
        byte[] input=concat(handshake(778,"mc.example.test",2),login(".Bedrock",ID));
        ch.writeInbound(Unpooled.wrappedBuffer(input));
        ByteBuf q=ch.readOutbound();
        Cursor qf=new Cursor(bytes(q)); Cursor qp=new Cursor(qf.take(qf.varInt()));qf.end();
        checkNetty(qp.varInt()==4 && qp.varInt()==TX && qp.string(64).equals("velocity:player_info") && qp.u8()==4,"outbound query");
        qp.end();
    }
    public static void main(String[] args) throws Exception {
        EmbeddedChannel ch=gate();
        try {
            open(ch);
            byte[] reply=response(TX,1,signed(profile(4,"203.0.113.42",ID,".Bedrock"),KEY));
            ch.writeInbound(Unpooled.wrappedBuffer(reply));
            byte[] replay=bytes(ch.readInbound());
            checkNetty(Arrays.equals(replay,accept(4,"203.0.113.42").bytes()),"verified native handshake replay");
            checkNetty(ch.pipeline().names().stream().noneMatch(n->n.contains("GateHandler")),"handler removes itself");
            checkNetty(ch.isOpen(),"verified connection remains open");
            byte[] world={1,2,3,4}; ch.writeInbound(Unpooled.wrappedBuffer(world));
            checkNetty(Arrays.equals(world,bytes(ch.readInbound())),"post-login data unchanged");
        } finally {ch.finishAndReleaseAll();}
        ch=gate();
        try {
            open(ch);
            ch.writeInbound(Unpooled.wrappedBuffer(response(TX,1,signed(profile(4,"203.0.113.42",ID,".Bedrock"),new byte[32]))));
            ch.runPendingTasks();
            checkNetty(!ch.isOpen() && ch.readInbound()==null,"bad signature closes channel, no replay");
        }finally{ch.finishAndReleaseAll();}
        ch=gate();
        try{
            byte[] status=concat(handshake(778,"mc.example.test",1),frame(new byte[]{0}));
            ch.writeInbound(Unpooled.wrappedBuffer(status));
            checkNetty(Arrays.equals(status,bytes(ch.readInbound())),"status passthrough");
        }finally{ch.finishAndReleaseAll();}
        System.out.println("PASS Netty adapter integration against real Spigot-bundled Netty");
    }
}
