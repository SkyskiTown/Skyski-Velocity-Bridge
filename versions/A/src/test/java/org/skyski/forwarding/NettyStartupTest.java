package org.skyski.forwarding;

import io.netty.bootstrap.ServerBootstrap;
import io.netty.buffer.ByteBuf;
import io.netty.channel.Channel;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;
import io.netty.channel.ChannelInitializer;
import io.netty.channel.ChannelOption;
import io.netty.channel.nio.NioEventLoopGroup;
import io.netty.channel.socket.SocketChannel;
import io.netty.channel.socket.nio.NioServerSocketChannel;
import io.netty.handler.codec.ByteToMessageDecoder;
import io.netty.util.ReferenceCountUtil;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

/** Real loopback TCP with the same startup/initializer ordering as the target server. */
public final class NettyStartupTest {
    public static void main(String[] args) throws Exception {
        var group = new NioEventLoopGroup(2);
        Channel parent = null;
        var completed = new CompletableFuture<String>();
        try {
            parent = new ServerBootstrap().group(group)
                .channel(NioServerSocketChannel.class).option(ChannelOption.AUTO_READ, false)
                .childHandler(new ChannelInitializer<SocketChannel>() {
                    @Override protected void initChannel(SocketChannel child) {
                        child.pipeline().addLast("decoder", new ByteToMessageDecoder() {
                            @Override protected void decode(ChannelHandlerContext ctx, ByteBuf in, List<Object> out) {
                                if (in.isReadable()) out.add(Integer.valueOf(in.readUnsignedByte()));
                            }
                        });
                        child.pipeline().addLast("packet_handler", new ChannelInboundHandlerAdapter() {
                            @Override public void channelRead(ChannelHandlerContext ctx, Object msg) {
                                completed.completeExceptionally(new AssertionError("packet bypassed the gate"));
                            }
                        });
                    }
                }).bind(new InetSocketAddress("127.0.0.1", 0)).sync().channel();

            Channel server = parent;
            server.eventLoop().submit(() -> {
                if (server.config().isAutoRead()) throw new AssertionError("unexpected auto read");
                server.pipeline().addFirst("accept-gate", new ChannelInboundHandlerAdapter() {
                    @Override public void channelRead(ChannelHandlerContext ctx, Object msg) {
                        Channel child = (Channel) msg;
                        child.pipeline().addFirst("install", new ChannelInboundHandlerAdapter() {
                            @Override public void channelActive(ChannelHandlerContext c) {
                                if (child.pipeline().get("packet_handler") == null) {
                                    completed.completeExceptionally(new AssertionError("initializer ordering"));
                                    child.close(); return;
                                }
                                child.pipeline().addBefore("packet_handler", "gate", new ChannelInboundHandlerAdapter() {
                                    @Override public void channelRead(ChannelHandlerContext gate, Object hello) {
                                        if (!Integer.valueOf(10).equals(hello)) {
                                            completed.completeExceptionally(new AssertionError("unexpected hello " + hello));
                                            gate.close(); return;
                                        }
                                        child.pipeline().addBefore("decoder", "raw", new ChannelInboundHandlerAdapter() {
                                            @Override public void channelRead(ChannelHandlerContext raw, Object reply) {
                                                try {
                                                    if (!(reply instanceof ByteBuf b) || b.readableBytes() != 1 || b.readUnsignedByte() != 99) {
                                                        completed.completeExceptionally(new AssertionError("raw reply missing"));
                                                    } else {
                                                        completed.complete("PASS: TCP child initialization and dynamic raw gate");
                                                    }
                                                } finally {
                                                    ReferenceCountUtil.release(reply); child.close();
                                                }
                                            }
                                        });
                                        // Acknowledge the first read to the client. The second byte
                                        // will come in the next actual TCP write.
                                        gate.writeAndFlush(gate.alloc().buffer().writeByte(42));
                                    }
                                });
                                c.fireChannelActive();
                                child.pipeline().remove(this);
                            }
                        });
                        ctx.fireChannelRead(msg);
                    }
                });
                server.config().setAutoRead(true);
            }).sync();
            try (Socket client = new Socket()) {
                client.connect((InetSocketAddress) server.localAddress(), 5000);
                client.setSoTimeout(5000);
                client.getOutputStream().write(10); client.getOutputStream().flush();
                if (client.getInputStream().read() != 42) throw new AssertionError("wrong TCP acknowledgement");
                client.getOutputStream().write(99); client.getOutputStream().flush();
                System.out.println(completed.get(5, TimeUnit.SECONDS));
            }
        } finally {
            if (parent != null) parent.close().sync();
            group.shutdownGracefully(0, 2, TimeUnit.SECONDS).sync();
        }
    }
}
