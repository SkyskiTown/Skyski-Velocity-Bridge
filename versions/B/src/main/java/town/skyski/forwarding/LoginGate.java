package town.skyski.forwarding;

import java.io.ByteArrayOutputStream;
import java.net.InetAddress;
import java.nio.ByteBuffer;
import java.nio.charset.*;
import java.security.*;
import java.util.*;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Independent implementation of the public Velocity login forwarding wire format.
 * No game code, Bukkit, Netty or Minecraft dependencies.
 * Only native 26.4 backend login (778); versions 1/4 of forwarding.
 */
public final class LoginGate {
    public static final int PROTOCOL = 778;
    public static final int MAX_PENDING = 65536;
    private static final int MAX_LEGACY_HOST = 32767;
    private final byte[] secret;
    private final int transaction;
    private byte[] pending = new byte[0];
    private int stage;
    private int protocol, port;
    private String host, username;
    private UUID loginUuid;
    private byte[] loginPacket;

    public LoginGate(byte[] key, int transaction) {
        if (key.length < 16 || key.length > 1024 || transaction < 0)
            throw new IllegalArgumentException("Invalid bridge configuration");
        this.secret = key.clone();
        this.transaction = transaction;
    }

    public enum Kind { WAIT, QUERY, PASS, REJECT }
    public record Result(Kind kind, byte[] bytes) {}
    private static Result result(Kind k) { return new Result(k, new byte[0]); }

    /** Feed arbitrary TCP chunks. PASS transfers the replacement stream to Spigot exactly once. */
    public Result feed(byte[] bytes) {
        if (stage >= 3 || bytes.length > MAX_PENDING - pending.length) return reject();
        try {
            pending = concat(pending, bytes);
            while (true) {
                if (pending.length == 0) return result(Kind.WAIT);
                Cursor input = new Cursor(pending);
                int size;
                try { size = input.varInt(); }
                catch (Incomplete ex) { return result(Kind.WAIT); }
                if (size <= 0 || size > MAX_PENDING - 5) return reject();
                if (input.remaining() < size) return result(Kind.WAIT);
                byte[] packet = input.take(size);
                pending = input.rest();
                Cursor p = new Cursor(packet);
                int id = p.varInt();
                if (stage == 0) {
                    if (id != 0) return reject();
                    protocol = p.varInt();
                    host = p.string(255);
                    port = p.u16();
                    int intent = p.varInt();
                    p.end();
                    if (host.isEmpty() || host.indexOf(0) >= 0 || host.chars().anyMatch(Character::isISOControl))
                        return reject();
                    if (intent == 1) return pass(concat(frame(packet), pending)); // status is not login
                    if (intent != 2 || protocol != PROTOCOL) return reject();
                    stage = 1;
                } else if (stage == 1) {
                    if (id != 0) return reject();
                    username = p.string(16);
                    if (username.isEmpty() || username.chars().anyMatch(c -> c == 0 || Character.isISOControl(c)))
                        return reject();
                    loginUuid = p.uuid();
                    p.end();
                    loginPacket = packet;
                    stage = 2;
                    if (pending.length != 0) return reject(); // must wait for our query
                    Writer q = new Writer();
                    q.vi(4).vi(transaction).str("velocity:player_info").u8(4);
                    return new Result(Kind.QUERY, frame(q.bytes()));
                } else {
                    if (id != 2 || p.varInt() != transaction || p.u8() != 1 || pending.length != 0)
                        return reject();
                    Profile profile = verify(p.rest(), secret);
                    if (!username.equals(profile.name()) || !loginUuid.equals(profile.uuid())) return reject();
                    String forwarded = host + "\0" + profile.address() + "\0" + profile.uuid().toString().replace("-", "")
                            + "\0" + propertiesJson(profile.properties());
                    if (forwarded.length() > MAX_LEGACY_HOST || forwarded.getBytes(StandardCharsets.UTF_8).length > MAX_LEGACY_HOST)
                        return reject();
                    Writer h = new Writer();
                    h.vi(0).vi(protocol).str(forwarded).u16(port).vi(2);
                    return pass(concat(frame(h.bytes()), frame(loginPacket)));
                }
            }
        } catch (RuntimeException e) {
            return reject(); // malformed input is never passed to Spigot
        }
    }

    private Result pass(byte[] bytes) {
        stage = 3; pending = new byte[0]; Arrays.fill(secret, (byte) 0);
        return new Result(Kind.PASS, bytes);
    }
    private Result reject() {
        stage = 4; pending = new byte[0]; Arrays.fill(secret, (byte) 0);
        return result(Kind.REJECT);
    }

    public record Property(String name, String value, String signature) {}
    public record Profile(String address, UUID uuid, String name, List<Property> properties) {}

    static Profile verify(byte[] signed, byte[] key) {
        if (signed.length <= 32 || signed.length > MAX_PENDING) throw new IllegalArgumentException("length");
        byte[] body = Arrays.copyOfRange(signed, 32, signed.length);
        byte[] sig = Arrays.copyOf(signed, 32);
        if (!MessageDigest.isEqual(sig, hmac(key, body))) throw new IllegalArgumentException("signature");
        Cursor c = new Cursor(body);
        int v = c.varInt();
        if (v != 1 && v != 4) throw new IllegalArgumentException("forwarding version");
        String addr = numericAddress(c.string(64));
        UUID uuid = c.uuid();
        String name = c.string(16);
        if (name.isEmpty() || name.chars().anyMatch(Character::isISOControl)) throw new IllegalArgumentException("name");
        int n = c.varInt();
        if (n < 0 || n > 64) throw new IllegalArgumentException("property count");
        List<Property> properties = new ArrayList<>();
        for (int i = 0; i < n; i++) {
            String prop = c.string(64), value = c.string(16384);
            int hasSig = c.u8();
            if (!prop.matches("[A-Za-z0-9_]{1,16}") || (hasSig != 0 && hasSig != 1)) throw new IllegalArgumentException("property");
            String signature = hasSig == 1 ? c.string(16384) : null;
            properties.add(new Property(prop, value, signature));
        }
        c.end();
        return new Profile(addr, uuid, name, List.copyOf(properties));
    }

    static String numericAddress(String addr) {
        // Avoid DNS resolution and reject zones, hostnames, ambiguous IPv4 and delimiter injection.
        if (addr.indexOf(':') >= 0) {
            if (!addr.matches("[0-9a-fA-F:.]+")) throw new IllegalArgumentException("IP");
            try { return InetAddress.getByName(addr).getHostAddress(); }
            catch (Exception ex) { throw new IllegalArgumentException("IP"); }
        }
        String[] parts = addr.split("\\.", -1);
        if (parts.length != 4) throw new IllegalArgumentException("IP");
        for (String p : parts) {
            if (!p.matches("0|[1-9][0-9]{0,2}") || Integer.parseInt(p) > 255)
                throw new IllegalArgumentException("IP");
        }
        return addr;
    }

    static byte[] hmac(byte[] key, byte[] data) {
        try {
            Mac m = Mac.getInstance("HmacSHA256");
            m.init(new SecretKeySpec(key, "HmacSHA256"));
            return m.doFinal(data);
        } catch (GeneralSecurityException ex) { throw new IllegalStateException(ex); }
    }

    static String propertiesJson(List<Property> props) {
        StringJoiner out = new StringJoiner(",", "[", "]");
        for (Property p : props) {
            out.add("{\"name\":" + json(p.name()) + ",\"value\":" + json(p.value()) +
                    (p.signature() == null ? "" : ",\"signature\":" + json(p.signature())) + "}");
        }
        return out.toString();
    }
    private static String json(String s) {
        StringBuilder b = new StringBuilder("\"");
        for (char c : s.toCharArray()) {
            if (c == '"' || c == '\\') b.append('\\').append(c);
            else if (c < 32) b.append(String.format(Locale.ROOT, "\\u%04x", (int)c));
            else b.append(c);
        }
        return b.append('"').toString();
    }

    static byte[] concat(byte[] a, byte[] b) {
        byte[] c = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, c, a.length, b.length);
        return c;
    }
    static byte[] frame(byte[] p) { return concat(new Writer().vi(p.length).bytes(), p); }
    static final class Incomplete extends IllegalArgumentException {}
    static final class Cursor {
        final byte[] b; int pos;
        Cursor(byte[] b) { this.b = b; }
        int remaining() { return b.length - pos; }
        int u8() { if (remaining() < 1) throw new Incomplete(); return b[pos++] & 255; }
        int u16() { return (u8() << 8) | u8(); }
        byte[] take(int n) { if (n < 0 || n > remaining()) throw new Incomplete(); byte[] r=Arrays.copyOfRange(b,pos,pos+n); pos+=n; return r; }
        byte[] rest() { return take(remaining()); }
        int varInt() {
            int v = 0;
            for (int i=0;i<5;i++) {
                int x=u8();
                if (i==4 && (x & 0xf0)!=0) throw new IllegalArgumentException("VarInt overflow");
                v |= (x & 127) << (7*i);
                if ((x & 128)==0) {
                    if (i>0 && (x&127)==0) throw new IllegalArgumentException("noncanonical VarInt");
                    return v;
                }
            }
            throw new IllegalArgumentException("VarInt");
        }
        String string(int max) {
            int len=varInt();
            if (len<0 || len>max*4) throw new IllegalArgumentException("String length");
            try {
                String s=StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                        .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(take(len))).toString();
                if(s.length()>max) throw new IllegalArgumentException("String length");
                return s;
            } catch (CharacterCodingException e) { throw new IllegalArgumentException("UTF-8", e); }
        }
        UUID uuid() { ByteBuffer x=ByteBuffer.wrap(take(16)); return new UUID(x.getLong(),x.getLong()); }
        void end() { if (remaining()!=0) throw new IllegalArgumentException("trailing data"); }
    }
    static final class Writer {
        final ByteArrayOutputStream b = new ByteArrayOutputStream();
        Writer u8(int x) { b.write(x); return this; }
        Writer u16(int x) { return u8(x >>> 8).u8(x); }
        Writer vi(int x) { while ((x & ~127)!=0) {u8((x&127)|128); x >>>=7;}return u8(x);}
        Writer bytes(byte[] a) { b.writeBytes(a); return this; }
        Writer str(String s) { byte[] a=s.getBytes(StandardCharsets.UTF_8);return vi(a.length).bytes(a);}
        Writer uuid(UUID x) { return bytes(ByteBuffer.allocate(16).putLong(x.getMostSignificantBits()).putLong(x.getLeastSignificantBits()).array()); }
        byte[] bytes() { return b.toByteArray(); }
    }
}
