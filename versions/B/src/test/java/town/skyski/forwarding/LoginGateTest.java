package town.skyski.forwarding;

import java.nio.charset.StandardCharsets;
import java.util.*;
import static town.skyski.forwarding.LoginGate.*;

public final class LoginGateTest {
    static final byte[] KEY="testing-only-0123456789-0123456789".getBytes(StandardCharsets.UTF_8);
    static final UUID ID=UUID.fromString("4ec1a312-412e-4141-b132-e9665b12d109");
    static final int TX=70123;
    static int tests;
    static byte[] handshake(int protocol,String host,int intent) {
        return frame(new Writer().vi(0).vi(protocol).str(host).u16(25565).vi(intent).bytes());
    }
    static byte[] login(String name,UUID uuid) {return frame(new Writer().vi(0).str(name).uuid(uuid).bytes());}
    static byte[] profile(int ver,String ip,UUID uuid,String name) {
        return new Writer().vi(ver).str(ip).uuid(uuid).str(name).vi(2)
            .str("textures").str("base64value").u8(1).str("base64signature")
            .str("sample").str("quote\" and slash\\ and \0").u8(0).bytes();
    }
    static byte[] signed(byte[] body,byte[] key) {return concat(hmac(key,body),body);}
    static byte[] response(int tx,int success,byte[] payload) {return frame(new Writer().vi(2).vi(tx).u8(success).bytes(payload).bytes());}
    static void check(boolean v,String m) {if(!v) throw new AssertionError(m); tests++; System.out.println("PASS "+m);}
    static LoginGate start() {
        var g=new LoginGate(KEY,TX);
        var r=g.feed(concat(handshake(778,"mc.example.test",2),login(".Bedrock",ID)));
        if(r.kind()!=Kind.QUERY) throw new AssertionError("query");
        return g;
    }
    static Result accept(int ver,String ip) {
        return start().feed(response(TX,1,signed(profile(ver,ip,ID,".Bedrock"),KEY)));
    }
    static void verifyOutput(Result r,String expectedIp) {
        if(r.kind()!=Kind.PASS) throw new AssertionError("not passed");
        var replay=new Cursor(r.bytes());
        var hs=new Cursor(replay.take(replay.varInt()));
        check(hs.varInt()==0 && hs.varInt()==778,"correct handshake packet and backend version");
        String[] h=hs.string(32767).split("\0",-1); // split on actual NUL
        check(h.length==4 && h[0].equals("mc.example.test") && h[1].equals(expectedIp) &&
                h[2].equals(ID.toString().replace("-","")),"authenticated virtual host, numeric IP, UUID");
        check(h[3].contains("\"name\":\"textures\"") && h[3].contains("\"signature\":\"base64signature\"") &&
                h[3].contains("\\u0000") && h[3].contains("\\\"") && h[3].contains("\\\\"),
                "signed and unsigned properties retained and safely JSON encoded");
        check(hs.u16()==25565 && hs.varInt()==2,"native login intent and port"); hs.end();
        check(Arrays.equals(frame(replay.take(replay.varInt())),login(".Bedrock",ID)),"original login packet preserved");
        replay.end();
    }
    public static void main(String[] args) {
        // Published RFC 4231 test vector independent of the fixture encoder.
        byte[] vectorKey=new byte[20]; Arrays.fill(vectorKey,(byte)0x0b);
        check(HexFormat.of().formatHex(hmac(vectorKey,"Hi There".getBytes(StandardCharsets.US_ASCII)))
               .equals("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),"RFC 4231 HMAC-SHA256");
        // Verify query, including ID/channel/version.
        var g=new LoginGate(KEY,TX);
        byte[] opening=concat(handshake(778,"mc.example.test",2),login(".Bedrock",ID));
        for(int i=0;i<opening.length-1;i++) if(g.feed(new byte[]{opening[i]}).kind()!=Kind.WAIT) throw new AssertionError("fragment");
        Result q=g.feed(new byte[]{opening[opening.length-1]});
        check(q.kind()==Kind.QUERY,"fragmented handshake and login");
        Cursor qr=new Cursor(q.bytes()); Cursor qp=new Cursor(qr.take(qr.varInt()));qr.end();
        check(qp.varInt()==4 && qp.varInt()==TX && qp.string(64).equals("velocity:player_info") && qp.u8()==4,"Modern query exact layout");qp.end();
        byte[] reply=response(TX,1,signed(profile(4,"203.0.113.42",ID,".Bedrock"),KEY));
        for(int i=0;i<reply.length-1;i++) if(g.feed(new byte[]{reply[i]}).kind()!=Kind.WAIT) throw new AssertionError("reply fragment");
        verifyOutput(g.feed(new byte[]{reply[reply.length-1]}),"203.0.113.42");
        verifyOutput(accept(1,"2001:db8::1"),"2001:db8:0:0:0:0:0:1");
        check(g.feed(reply).kind()==Kind.REJECT,"gate cannot be reused");
        byte[] bad=signed(profile(4,"203.0.113.42",ID,".Bedrock"),KEY);bad[0]^=1;
        check(start().feed(response(TX,1,bad)).kind()==Kind.REJECT,"tampered HMAC");
        bad=signed(profile(4,"203.0.113.42",ID,".Bedrock"),KEY);bad[bad.length-1]^=1;
        check(start().feed(response(TX,1,bad)).kind()==Kind.REJECT,"tampered signed payload");
        check(start().feed(response(TX,1,signed(profile(4,"203.0.113.42",ID,".Bedrock"),new byte[32]))).kind()==Kind.REJECT,"wrong shared secret");
        check(start().feed(response(TX+1,1,signed(profile(4,"203.0.113.42",ID,".Bedrock"),KEY))).kind()==Kind.REJECT,"wrong transaction");
        check(start().feed(response(TX,0,new byte[0])).kind()==Kind.REJECT,"direct client declined forwarding");
        check(start().feed(response(TX,2,new byte[0])).kind()==Kind.REJECT,"invalid success boolean");
        check(accept(2,"203.0.113.42").kind()==Kind.REJECT,"unsupported version 2");
        check(accept(3,"203.0.113.42").kind()==Kind.REJECT,"unsupported version 3");
        check(accept(5,"203.0.113.42").kind()==Kind.REJECT,"unknown version");
        check(accept(4,"example.com").kind()==Kind.REJECT,"hostname not treated as IP");
        check(accept(4,"999.0.0.1").kind()==Kind.REJECT,"invalid IPv4");
        check(accept(4,"127.00.0.1").kind()==Kind.REJECT,"ambiguous IPv4");
        check(accept(4,"fe80::1%eth0").kind()==Kind.REJECT,"IPv6 zone rejected");
        check(start().feed(response(TX,1,signed(profile(4,"203.0.113.42",UUID.randomUUID(),".Bedrock"),KEY))).kind()==Kind.REJECT,"identity UUID mismatch");
        check(start().feed(response(TX,1,signed(profile(4,"203.0.113.42",ID,"Other"),KEY))).kind()==Kind.REJECT,"identity name mismatch");
        check(start().feed(response(TX,1,signed(concat(profile(4,"203.0.113.42",ID,".Bedrock"),new byte[]{0}),KEY))).kind()==Kind.REJECT,"trailing signed bytes");
        check(new LoginGate(KEY,TX).feed(handshake(779,"mc.example.test",2)).kind()==Kind.REJECT,"unsupported backend protocol");
        check(new LoginGate(KEY,TX).feed(handshake(778,"mc.example.test\0spoof",2)).kind()==Kind.REJECT,"direct legacy forwarding rejected");
        check(new LoginGate(KEY,TX).feed(handshake(778,"mc.example.test",3)).kind()==Kind.REJECT,"unsupported transfer intent");
        check(new LoginGate(KEY,TX).feed(new byte[MAX_PENDING+1]).kind()==Kind.REJECT,"connection buffer bound");
        check(new LoginGate(KEY,TX).feed(new byte[]{(byte)0x80,0}).kind()==Kind.REJECT,"noncanonical frame length");
        check(new LoginGate(KEY,TX).feed(new byte[]{(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff}).kind()==Kind.REJECT,"overflowed frame length");
        check(new LoginGate(KEY,TX).feed(concat(opening,new byte[]{1})).kind()==Kind.REJECT,"pipelined response before challenge");
        check(start().feed(concat(reply,new byte[]{1})).kind()==Kind.REJECT,"unexpected packet after response");
        byte[] status=concat(handshake(778,"mc.example.test",1),frame(new byte[]{0}));
        Result sr=new LoginGate(KEY,TX).feed(status);
        check(sr.kind()==Kind.PASS && Arrays.equals(sr.bytes(),status),"status request unchanged");
        check(start().feed(response(TX,1,new byte[32])).kind()==Kind.REJECT,"truncated payload");
        byte[] tooMany=new Writer().vi(4).str("203.0.113.42").uuid(ID).str(".Bedrock").vi(65).bytes();
        check(start().feed(response(TX,1,signed(tooMany,KEY))).kind()==Kind.REJECT,"excessive property count");
        check(start().feed(response(TX,1,signed(new Writer().vi(4).str("203.0.113.42").uuid(ID).vi(1).u8(255).bytes(),KEY))).kind()==Kind.REJECT,"malformed UTF-8");
        byte[] longProperty=new Writer().vi(4).str("203.0.113.42").uuid(ID).str(".Bedrock").vi(1)
                .str("property_name_too_long").str("x").u8(0).bytes();
        check(start().feed(response(TX,1,signed(longProperty,KEY))).kind()==Kind.REJECT,
                "reject property names Spigot would silently strip");
        System.out.println("PASS total assertions: "+tests);
    }
}
