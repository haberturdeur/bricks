package org.bricks.cards;

import java.io.IOException;
import java.util.Arrays;

/** Raw four-byte user pages, without an application schema. */
public final class CardAccess {
    public static final int FIRST = 4, LAST = 15, SIZE = 48;
    public interface Card extends AutoCloseable {
        byte[] uid();
        byte[] readPages(int first) throws IOException;
        void writePage(int page, byte[] bytes) throws IOException;
        void close() throws IOException;
    }
    public static byte[] read(Card card) throws IOException {
        byte[] result = new byte[SIZE];
        for (int page = FIRST; page <= LAST; page += 4) {
            byte[] data = card.readPages(page);
            if (data.length != 16) throw new IOException("Incomplete card read");
            System.arraycopy(data, 0, result, (page - FIRST) * 4, 16);
        }
        return result;
    }
    public static byte[] parse(String text) {
        String clean = text.replaceAll("\\s", "");
        if (clean.length() != SIZE * 2 || !clean.matches("[0-9a-fA-F]+"))
            throw new IllegalArgumentException("Enter exactly 48 bytes (96 hex digits) for pages 4–15");
        byte[] out = new byte[SIZE];
        for (int i = 0; i < SIZE; i++) out[i] = (byte) Integer.parseInt(clean.substring(i * 2, i * 2 + 2), 16);
        return out;
    }
    public static String hex(byte[] data) {
        StringBuilder text = new StringBuilder();
        for (byte b : data) text.append(String.format(java.util.Locale.ROOT, "%02X", b & 255));
        return text.toString();
    }
    public static final class Write {
        private final byte[] uid, before, after;
        private boolean consumed;
        public Write(byte[] uid, byte[] before, byte[] after) {
            if (uid.length == 0 || before.length != SIZE || after.length != SIZE) throw new IllegalArgumentException("Invalid snapshot");
            this.uid = uid.clone(); this.before = before.clone(); this.after = after.clone();
        }
        public synchronized void apply(Card card) throws IOException {
            if (consumed) throw new IOException("Write already attempted; read the card again");
            consumed = true;
            if (!Arrays.equals(uid, card.uid())) throw new IOException("Different card; nothing written");
            if (!Arrays.equals(before, read(card))) throw new IOException("Card changed since reading; nothing written");
            int verified = 0;
            try {
                for (int page = FIRST; page <= LAST; page++) {
                    int offset = (page - FIRST) * 4;
                    byte[] desired = Arrays.copyOfRange(after, offset, offset + 4);
                    if (Arrays.equals(desired, Arrays.copyOfRange(before, offset, offset + 4))) continue;
                    card.writePage(page, desired);
                    byte[] actual = card.readPages(page);
                    if (actual.length != 16 || !Arrays.equals(desired, Arrays.copyOf(actual, 4))) throw new IOException("Readback mismatch at page " + page);
                    verified++;
                }
                if (!Arrays.equals(after, read(card))) throw new IOException("Final readback mismatch");
            } catch (IOException error) {
                throw new IOException("Write incomplete (" + verified + " changed pages verified). Read again; some pages may have changed. " + error.getMessage(), error);
            }
        }
    }
}
