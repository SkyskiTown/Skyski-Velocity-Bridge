package org.skyski.forwarding;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.UUID;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** Dependency-free executable tests for the authenticated-wire codec. No production secrets. */
public final class ForwardingDataTest {
    private static final byte[] SECRET = "test-only-not-a-production-secret-123456789".getBytes(StandardCharsets.UTF_8);
    private static final UUID UUID_VALUE = UUID.fromString("667233ea-8dce-413d-ab93-33b17942e8fe");
    private static int passed;
    private static int failed;
    interface Test { void run() throws Exception; }
    static void test(String name, Test test) {
        try { test.run(); passed++; System.out.println("PASS " + name); }
        catch (Throwable ex) { failed++; System.err.println("FAIL " + name); ex.printStackTrace(); }
    }
    static void check(boolean result) { if (!result) throw new AssertionError(); }
    static void reject(byte[] message) throws Exception {
        try { ForwardingData.decode(SECRET, message); throw new AssertionError("Accepted invalid test payload"); }
        catch (ForwardingData.Invalid expected) {}
    }
    static byte[] sign(byte[] body) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(SECRET, "HmacSHA256"));
        byte[] result = new byte[32 + body.length];
        System.arraycopy(mac.doFinal(body), 0, result, 0, 32);
        System.arraycopy(body, 0, result, 32, body.length);
        return result;
    }
    static void varint(DataOutputStream out, int number) throws IOException {
        while ((number & ~0x7f) != 0) {
            out.writeByte((number & 0x7f) | 0x80);
            number >>>= 7;
        }
        out.writeByte(number);
    }
    static void text(DataOutputStream out, String str) throws IOException {
        byte[] bytes = str.getBytes(StandardCharsets.UTF_8);
        varint(out, bytes.length);
        out.write(bytes);
    }
    static byte[] base(int version, String ip, UUID uuid, String name, int count) throws IOException {
        var bytes = new ByteArrayOutputStream();
        var out = new DataOutputStream(bytes);
        varint(out, version); text(out, ip); out.writeLong(uuid.getMostSignificantBits());
        out.writeLong(uuid.getLeastSignificantBits()); text(out, name); varint(out, count);
        return bytes.toByteArray();
    }
    static byte[] props(String ip, String name, String propertyName, int flag) throws IOException {
        var bytes = new ByteArrayOutputStream();
        bytes.write(base(1, ip, UUID_VALUE, name, 1));
        var out = new DataOutputStream(bytes);
        text(out, propertyName); text(out, "skin-data"); out.writeByte(flag);
        if (flag == 1) text(out, "skin-signature");
        return bytes.toByteArray();
    }
    public static void main(String[] args) throws Exception {
        test("valid IPv4 / UUID / username / texture properties", () -> {
            var p = ForwardingData.decode(SECRET, sign(props("192.0.2.10", "Skyski", "textures", 1)));
            check(p.address().getHostAddress().equals("192.0.2.10"));
            check(p.uuid().equals(UUID_VALUE) && p.name().equals("Skyski"));
            check(p.properties().size() == 1);
            check(p.properties().get(0).value().equals("skin-data"));
            check(p.properties().get(0).signature().equals("skin-signature"));
        });
        test("valid IPv6 / Floodgate-style name / unsigned property", () -> {
            var p = ForwardingData.decode(SECRET, sign(props("2001:db8::1", ".Bedrock", "textures", 0)));
            check(p.address().getAddress().length == 16);
            check(p.name().equals(".Bedrock") && p.properties().get(0).signature() == null);
        });
        test("valid no properties", () -> check(ForwardingData.decode(SECRET,
            sign(base(1,"127.0.0.1", UUID_VALUE, "Local", 0))).properties().isEmpty()));
        test("wrong MAC", () -> { byte[] p=sign(base(1,"127.0.0.1",UUID_VALUE,"Local",0)); p[0]^=1; reject(p); });
        test("altered signed bytes", () -> { byte[] p=sign(base(1,"127.0.0.1",UUID_VALUE,"Local",0)); p[p.length-2]^=1; reject(p); });
        test("unsigned payload", () -> reject(base(1,"127.0.0.1",UUID_VALUE,"Local",0)));
        test("unsupported version", () -> reject(sign(base(4,"127.0.0.1",UUID_VALUE,"Local",0))));
        test("DNS name (no DNS resolution)", () -> reject(sign(base(1,"example.invalid",UUID_VALUE,"Local",0))));
        test("invalid address", () -> reject(sign(base(1,"999.2.3.4",UUID_VALUE,"Local",0))));
        test("nil UUID", () -> reject(sign(base(1,"127.0.0.1",new UUID(0,0),"Local",0))));
        test("empty username", () -> reject(sign(base(1,"127.0.0.1",UUID_VALUE,"",0))));
        test("long username", () -> reject(sign(base(1,"127.0.0.1",UUID_VALUE,"01234567890123456",0))));
        test("too many properties", () -> reject(sign(base(1,"127.0.0.1",UUID_VALUE,"Local",17))));
        test("truncated property", () -> reject(sign(base(1,"127.0.0.1",UUID_VALUE,"Local",1))));
        test("invalid property names", () -> reject(sign(props("127.0.0.1", "Local", "invalid-key", 0))));
        test("overlong property signature", () -> {
            var bytes = new ByteArrayOutputStream();
            bytes.write(base(1,"127.0.0.1",UUID_VALUE,"Local",1));
            var out = new DataOutputStream(bytes);
            text(out,"textures"); text(out,"skin"); out.writeByte(1); text(out,"x".repeat(1025));
            reject(sign(bytes.toByteArray()));
        });
        test("invalid boolean", () -> reject(sign(props("127.0.0.1", "Local", "textures", 2))));
        test("trailing data", () -> { byte[] p=base(1,"127.0.0.1",UUID_VALUE,"Local",0); reject(sign(Arrays.copyOf(p,p.length+1))); });
        test("oversized message", () -> reject(new byte[ForwardingData.MAX_PACKET+1]));
        test("truncated MAC", () -> reject(new byte[31]));
        test("noncanonical VarInt", () -> reject(sign(new byte[]{(byte)0x81,0})));
        test("negative/overflow VarInt", () -> reject(sign(new byte[]{-1,-1,-1,-1,15})));
        test("malformed UTF-8", () -> reject(sign(new byte[]{1,1,(byte)0xff})));
        test("query ID / response header parsing", () -> {
            var r=new ForwardingData.Reader(ByteBuffer.wrap(new byte[]{2,(byte)0xac,2,1,9}));
            check(r.varInt()==2 && r.varInt()==300 && r.booleanValue());
            check(Arrays.equals(r.remaining(),new byte[]{9}));
        });
        System.out.printf("RESULT %d passed / %d failed%n", passed, failed);
        if (failed != 0) System.exit(1);
    }
}
