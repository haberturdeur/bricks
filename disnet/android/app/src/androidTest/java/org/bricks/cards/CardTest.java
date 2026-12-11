package org.bricks.cards;

import android.test.InstrumentationTestCase;
import java.io.IOException;
import java.util.Arrays;

public final class CardTest extends InstrumentationTestCase {
    static final class Fake implements CardAccess.Card {
        byte[] data = new byte[48]; byte[] id = {1,2,3,4}; int writes; boolean fail, corrupt;
        public byte[] uid() { return id; }
        public byte[] readPages(int page) {
            byte[] out = new byte[16];
            for (int i = 0; i < 16; i++) out[i] = data[((page - 4) * 4 + i) % 48];
            return out;
        }
        public void writePage(int page, byte[] value) throws IOException {
            if (page < 4 || page > 15) throw new AssertionError("Protected page write");
            if (fail && writes == 1) throw new IOException("Tag removed");
            writes++; if (!corrupt) System.arraycopy(value,0,data,(page-4)*4,4);
        }
        public void close() {}
    }
    public void testReadEditWriteAndVerify() throws Exception {
        Fake card = new Fake(); byte[] before = CardAccess.read(card), desired = before.clone();
        desired[0] = 12; desired[47] = (byte) 255;
        CardAccess.Write write = new CardAccess.Write(card.uid(),before,desired);
        write.apply(card); assertTrue(Arrays.equals(desired,CardAccess.read(card))); assertEquals(2,card.writes);
        try { write.apply(card); fail("repeated write"); } catch (IOException expected) {}
    }
    public void testDifferentCardAndChangedDataPreventWrites() throws Exception {
        Fake card = new Fake(); byte[] before = CardAccess.read(card);
        CardAccess.Write write = new CardAccess.Write(new byte[]{9},before,before);
        try { write.apply(card); fail("wrong UID"); } catch (IOException expected) {}
        write = new CardAccess.Write(card.uid(),before,before); card.data[0] = 1;
        try { write.apply(card); fail("stale data"); } catch (IOException expected) {}
        assertEquals(0,card.writes);
    }
    public void testReadbackMismatchAndPartialWriteReported() throws Exception {
        Fake card = new Fake(); byte[] desired = new byte[48]; Arrays.fill(desired,(byte) 1);
        card.corrupt = true;
        try { new CardAccess.Write(card.uid(),card.data,desired).apply(card); fail("mismatch"); }
        catch (IOException expected) { assertTrue(expected.getMessage().contains("Readback mismatch")); }
        card.corrupt = false; card.writes = 0; card.fail = true;
        try { new CardAccess.Write(card.uid(),card.data,desired).apply(card); fail("partial"); }
        catch (IOException expected) { assertTrue(expected.getMessage().contains("1 changed pages verified")); }
    }
    public void testHexValidationAndSnapshotCopies() throws Exception {
        try { CardAccess.parse("00"); fail("short input"); } catch (IllegalArgumentException expected) {}
        Fake card = new Fake(); byte[] before = card.data.clone(), desired = card.data.clone(); desired[0] = 9;
        CardAccess.Write write = new CardAccess.Write(card.id,before,desired); desired[0] = 8; before[0] = 7;
        write.apply(card); assertEquals(9,card.data[0]);
        assertTrue(Arrays.equals(card.data,CardAccess.parse(CardAccess.hex(card.data))));
    }
    public void testLeavingScreenCancelsArmedWrite() throws Exception {
        android.content.Intent intent = new android.content.Intent(getInstrumentation().getTargetContext(), MainActivity.class);
        intent.addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK);
        MainActivity activity = (MainActivity) getInstrumentation().startActivitySync(intent);
        java.lang.reflect.Field pending = MainActivity.class.getDeclaredField("pending");
        pending.setAccessible(true);
        pending.set(activity, new CardAccess.Write(new byte[]{1}, new byte[48], new byte[48]));
        getInstrumentation().runOnMainSync(() -> getInstrumentation().callActivityOnPause(activity));
        assertNull(pending.get(activity));
        getInstrumentation().runOnMainSync(activity::finish);
    }
    public void testAppLaunchAndNoImplicitWrite() throws Exception {
        android.content.Intent intent = new android.content.Intent(getInstrumentation().getTargetContext(), MainActivity.class);
        intent.addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK);
        android.app.Activity activity = getInstrumentation().startActivitySync(intent);
        getInstrumentation().runOnMainSync(() -> {
            android.widget.Button button = activity.findViewById(R.id.review_write);
            assertFalse(button.isEnabled());
            android.widget.TextView state = activity.findViewById(R.id.card_status);
            assertTrue(state.getText().length() > 0);
            activity.finish();
        });
    }
}
