package town.skyski.forwarding;

import io.netty.bootstrap.ServerBootstrap;
import io.netty.buffer.ByteBuf;
import io.netty.channel.*;
import io.netty.channel.nio.NioEventLoopGroup;
import io.netty.channel.socket.SocketChannel;
import io.netty.channel.socket.nio.NioServerSocketChannel;
import java.lang.reflect.Constructor;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import static town.skyski.forwarding.LoginGate.*;

/** Real TCP test double for the native backend decoder, not a Minecraft server. */
public final class NettyProxyFixture {
    public static void main(String[] args) throws Exception {
        if(args.length!=3 && args.length!=4)throw new IllegalArgumentException("port test-secret-file random-test-name [reject]");
        boolean reject=args.length==4 && args[3].equals("reject");
        int port=Integer.parseInt(args[0]);
        byte[] secret=String.join("",Files.readAllLines(Path.of(args[1]))).getBytes(StandardCharsets.UTF_8);
        String testName=args[2];
        UUID expected=UUID.nameUUIDFromBytes(("OfflinePlayer:"+testName).getBytes(StandardCharsets.UTF_8));
        Constructor<?> constructor=Class.forName("town.skyski.forwarding.BridgePlugin$GateHandler").getDeclaredConstructor(LoginGate.class);
        constructor.setAccessible(true);
        CountDownLatch done=new CountDownLatch(1);
        SecureRandom random=new SecureRandom();
        EventLoopGroup parent=new NioEventLoopGroup(1), child=new NioEventLoopGroup(1);
        try {
            Channel listener=new ServerBootstrap().group(parent,child).channel(NioServerSocketChannel.class)
                 .childHandler(new ChannelInitializer<SocketChannel>() {
                     @Override protected void initChannel(SocketChannel ch) throws Exception {
                         ch.pipeline().addFirst("gate",(ChannelHandler)constructor.newInstance(new LoginGate(secret,random.nextInt(Integer.MAX_VALUE))));
                         ch.pipeline().addLast("fixture",new ChannelInboundHandlerAdapter(){
                             private boolean receivedReplay;
                             @Override public void channelInactive(ChannelHandlerContext ctx) {
                                 if(reject && !receivedReplay){
                                     System.out.println("PASS real Velocity wrong shared secret closed connection without native handshake replay");
                                     System.out.flush();done.countDown();
                                 }
                                 ctx.fireChannelInactive();
                             }
                             @Override public void channelRead(ChannelHandlerContext ctx,Object msg) {
                                 receivedReplay=true;
                                 if(!(msg instanceof ByteBuf buf)){ctx.close();throw new AssertionError("expected raw framed bytes");}
                                 try{
                                     if(reject)throw new AssertionError("wrong secret produced native replay");
                                     byte[] b=new byte[buf.readableBytes()];buf.readBytes(b);
                                     Cursor frames=new Cursor(b);
                                     Cursor h=new Cursor(frames.take(frames.varInt()));
                                     if(h.varInt()!=0 || h.varInt()!=778)throw new AssertionError("handshake");
                                     String[] info=h.string(32767).split("\0",-1);
                                     if(info.length!=4||!info[1].equals("127.0.0.1")||!info[2].equals(expected.toString().replace("-","")))
                                         throw new AssertionError("actual proxy address or UUID not preserved");
                                     h.u16();if(h.varInt()!=2)throw new AssertionError("not login");h.end();
                                     Cursor login=new Cursor(frames.take(frames.varInt()));
                                     if(login.varInt()!=0 || !login.string(16).equals(testName) || !login.uuid().equals(expected))throw new AssertionError("actual login name/UUID");
                                     login.end();frames.end();
                                     System.out.println("PASS real Velocity signed player identity reached compiled GateHandler and native-handshake test double");
                                     System.out.flush();done.countDown();
                                 }catch(RuntimeException|AssertionError e){
                                     System.err.println("FAILED fixture: "+e);
                                 }finally{buf.release();ctx.close();}
                             }
                         });
                     }
                 }).bind(new InetSocketAddress("127.0.0.1",port)).sync().channel();
            System.out.println("READY test-double");System.out.flush();
            if(!done.await(40,TimeUnit.SECONDS))throw new AssertionError("No valid real Velocity forwarding received");
            listener.close().sync();
        }finally{
            parent.shutdownGracefully(0,2,TimeUnit.SECONDS).sync();
            child.shutdownGracefully(0,2,TimeUnit.SECONDS).sync();
        }
    }
}
