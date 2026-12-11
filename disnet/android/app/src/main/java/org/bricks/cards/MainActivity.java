package org.bricks.cards;

import android.app.Activity;
import android.app.AlertDialog;
import android.nfc.NfcAdapter;
import android.os.Bundle;
import android.widget.*;
import android.graphics.Typeface;
import java.util.concurrent.Executors;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.atomic.AtomicBoolean;

public final class MainActivity extends Activity {
    private NfcAdapter adapter;
    private TextView status;
    private EditText editor;
    private Button prepare;
    private final ExecutorService io = Executors.newSingleThreadExecutor();
    private final AtomicBoolean busy = new AtomicBoolean();
    private volatile boolean foreground;
    private volatile int generation;
    private volatile CardAccess.Card active;
    private CardAccess.Write pending;
    private byte[] uid, snapshot;

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        LinearLayout layout = new LinearLayout(this); layout.setOrientation(LinearLayout.VERTICAL); layout.setPadding(24, 24, 24, 24);
        TextView title = new TextView(this); title.setText("Bricks Cards — raw NFC pages"); title.setTextSize(22); layout.addView(title);
        TextView help = new TextView(this); help.setText("Tap a MIFARE Ultralight-compatible card to read user pages 4–15. Edit hex bytes, review, then tap the same card to write. No card formatting or permanent locking."); layout.addView(help);
        status = new TextView(this); status.setId(R.id.card_status); layout.addView(status);
        editor = new EditText(this); editor.setId(R.id.card_bytes); editor.setMinLines(6); editor.setTypeface(Typeface.MONOSPACE); editor.setHint("48 raw bytes, hexadecimal"); layout.addView(editor);
        prepare = new Button(this); prepare.setId(R.id.review_write); prepare.setText("Review write"); prepare.setEnabled(false); layout.addView(prepare);
        Button cancel = new Button(this); cancel.setText("Cancel write / read card"); layout.addView(cancel);
        cancel.setOnClickListener(v -> { pending = null; status.setText("Write cancelled. Tap a card to read."); });
        prepare.setOnClickListener(v -> review());
        ScrollView scroll = new ScrollView(this); scroll.addView(layout); setContentView(scroll);
        scroll.setOnApplyWindowInsetsListener((view, insets) -> {
            view.setPadding(insets.getSystemWindowInsetLeft(), insets.getSystemWindowInsetTop(),
                insets.getSystemWindowInsetRight(), insets.getSystemWindowInsetBottom());
            return insets;
        });
        adapter = NfcAdapter.getDefaultAdapter(this);
    }
    private void review() {
        if (snapshot == null || busy.get()) return;
        try {
            byte[] desired = CardAccess.parse(editor.getText().toString());
            CardAccess.Write request = new CardAccess.Write(uid, snapshot, desired);
            int epoch = generation;
            new AlertDialog.Builder(this).setTitle("Write card " + CardAccess.hex(uid) + "?")
                .setMessage("Replace user pages 4–15 with:\n" + CardAccess.hex(desired) + "\n\nExisting card data may be overwritten. Removing the card can leave a partial write.")
                .setNegativeButton("Cancel", null).setPositiveButton("Arm write", (dialog, which) -> {
                    if (!foreground || busy.get() || epoch != generation) return;
                    pending = request; status.setText("Write armed. Tap the same card. Leaving this screen cancels it.");
                }).show();
        } catch (IllegalArgumentException error) { status.setText(error.getMessage()); }
    }
    @Override public void onResume() {
        super.onResume(); foreground = true;
        if (adapter == null) { status.setText("NFC is unavailable on this device."); return; }
        if (!adapter.isEnabled()) { status.setText("Enable NFC in Android settings, then return here."); return; }
        status.setText("Ready. Tap a card to read pages 4–15.");
        adapter.enableReaderMode(this, tag -> runOnUiThread(() -> {
            if (!foreground || !busy.compareAndSet(false, true)) return;
            int epoch = generation;
            CardAccess.Write write = pending; pending = null; prepare.setEnabled(false);
            status.setText(write == null ? "Reading…" : "Writing and verifying…");
            io.execute(() -> {
                try (CardAccess.Card card = new NfcCard(tag)) {
                    active = card;
                    if (!foreground || epoch != generation) return;
                    if (write != null) write.apply(card);
                    byte[] data = CardAccess.read(card), id = card.uid();
                    runOnUiThread(() -> {
                        if (!foreground || epoch != generation) return;
                        snapshot = data; uid = id; editor.setText(CardAccess.hex(data)); prepare.setEnabled(true);
                        status.setText((write == null ? "Read " : "Write verified: ") + CardAccess.hex(id) + " — pages 4–15");
                    });
                } catch (Exception error) {
                    runOnUiThread(() -> {
                        if (!foreground || epoch != generation) return;
                        snapshot = null; prepare.setEnabled(false); status.setText(error.getMessage() + ". Tap to read again.");
                    });
                } finally { active = null; busy.set(false); }
            });
        }), NfcAdapter.FLAG_READER_NFC_A | NfcAdapter.FLAG_READER_SKIP_NDEF_CHECK, null);
    }
    @Override public void onPause() {
        foreground = false; generation++; pending = null; snapshot = null; prepare.setEnabled(false);
        if (adapter != null) adapter.disableReaderMode(this);
        CardAccess.Card card = active;
        if (card != null) { try { card.close(); } catch (Exception ignored) {} }
        super.onPause();
    }
    @Override public void onDestroy() { io.shutdownNow(); super.onDestroy(); }
}
