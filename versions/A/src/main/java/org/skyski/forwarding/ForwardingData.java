package org.skyski.forwarding;

import com.google.common.net.InetAddresses;
import java.net.InetAddress;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.nio.charset.CodingErrorAction;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** Velocity modern forwarding v1. Authenticated bytes are parsed only after MAC verification. */
final class ForwardingData {
    static final int MAX_PACKET = 1_048_576;
    static final int MAX_PROPERTIES = 16;
    static final int VERSION = 1;

    record Property(String name, String value, String signature) {}
    record Profile(InetAddress address, UUID uuid, String name, List<Property> properties) {}

    static Profile decode(byte[] secret, byte[] signed) throws Invalid {
        if (secret.length < 32 || signed.length < 33 || signed.length > MAX_PACKET) {
            throw new Invalid("invalid forwarding data size");
        }
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret, "HmacSHA256"));
            mac.update(signed, 32, signed.length - 32);
            byte[] expected = mac.doFinal();
            byte[] actual = java.util.Arrays.copyOf(signed, 32);
            if (!MessageDigest.isEqual(expected, actual)) throw new Invalid("invalid forwarding signature");
        } catch (GeneralSecurityException e) {
            throw new Invalid("HMAC unavailable", e);
        }

        Reader reader = new Reader(ByteBuffer.wrap(signed, 32, signed.length - 32).slice());
        if (reader.varInt() != VERSION) throw new Invalid("unsupported forwarding version");
        InetAddress address;
        try {
            address = InetAddresses.forString(reader.string(64));
        } catch (IllegalArgumentException e) {
            throw new Invalid("invalid forwarded IP address", e);
        }
        UUID uuid = new UUID(reader.longValue(), reader.longValue());
        if (uuid.getMostSignificantBits() == 0 && uuid.getLeastSignificantBits() == 0) {
            throw new Invalid("empty profile UUID");
        }
        String name = reader.string(16);
        if (name.isEmpty()) throw new Invalid("empty profile name");
        int count = reader.varInt();
        if (count > MAX_PROPERTIES) throw new Invalid("too many profile properties");
        List<Property> properties = new ArrayList<>(count);
        for (int i = 0; i < count; i++) {
            String propertyName = reader.string(16);
            // Exact subset retained by Spigot 26.4's original createOfflineProfile().
            if (!propertyName.matches("[A-Za-z0-9_]{1,16}")) {
                throw new Invalid("property name incompatible with Spigot");
            }
            String value = reader.string(32767);
            String signature = reader.booleanValue() ? reader.string(1024) : null;
            properties.add(new Property(propertyName, value, signature));
        }
        if (reader.buf.hasRemaining()) throw new Invalid("unexpected trailing bytes");
        return new Profile(address, uuid, name, List.copyOf(properties));
    }

    static final class Reader {
        private final ByteBuffer buf;
        Reader(ByteBuffer buf) { this.buf = buf; }
        int varInt() throws Invalid {
            int value = 0;
            for (int i = 0; i < 5; i++) {
                int next = unsignedByte();
                if (i == 4 && (next & 0xf8) != 0) throw new Invalid("VarInt overflow");
                value |= (next & 0x7f) << (7 * i);
                if ((next & 0x80) == 0) {
                    if (i > 0 && (next & 0x7f) == 0) throw new Invalid("noncanonical VarInt");
                    return value;
                }
            }
            throw new Invalid("invalid VarInt");
        }
        int unsignedByte() throws Invalid {
            if (!buf.hasRemaining()) throw new Invalid("truncated forwarding data");
            return Byte.toUnsignedInt(buf.get());
        }
        boolean booleanValue() throws Invalid {
            int value = unsignedByte();
            if (value > 1) throw new Invalid("invalid boolean");
            return value == 1;
        }
        long longValue() throws Invalid {
            if (buf.remaining() < 8) throw new Invalid("truncated UUID");
            return buf.getLong();
        }
        String string(int maxChars) throws Invalid {
            int n = varInt();
            if (n > maxChars * 3 || n > buf.remaining()) throw new Invalid("invalid string size");
            ByteBuffer part = buf.slice();
            part.limit(n);
            buf.position(buf.position() + n);
            try {
                String result = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(part).toString();
                if (result.length() > maxChars) throw new Invalid("string too long");
                return result;
            } catch (CharacterCodingException e) {
                throw new Invalid("invalid UTF-8", e);
            }
        }
        byte[] remaining() {
            byte[] result = new byte[buf.remaining()];
            buf.get(result);
            return result;
        }
    }

    static final class Invalid extends Exception {
        Invalid(String message) { super(message); }
        Invalid(String message, Throwable cause) { super(message, cause); }
    }
}
