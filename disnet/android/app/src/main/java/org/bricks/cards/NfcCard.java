package org.bricks.cards;

import android.nfc.Tag;
import android.nfc.tech.MifareUltralight;
import java.io.IOException;

final class NfcCard implements CardAccess.Card {
    private final MifareUltralight tech;
    private final byte[] uid;
    NfcCard(Tag tag) throws IOException {
        uid = tag.getId().clone();
        tech = MifareUltralight.get(tag);
        if (tech == null) throw new IOException("This phone/tag does not support raw MIFARE Ultralight access");
        try { tech.connect(); tech.setTimeout(2000); }
        catch (IOException | RuntimeException error) { try { tech.close(); } catch (IOException ignored) {} throw error; }
    }
    public byte[] uid() { return uid.clone(); }
    public byte[] readPages(int page) throws IOException { return tech.readPages(page); }
    public void writePage(int page, byte[] data) throws IOException {
        if (page < CardAccess.FIRST || page > CardAccess.LAST || data.length != 4) throw new IOException("Protected page range");
        tech.writePage(page, data);
    }
    public void close() throws IOException { tech.close(); }
}
