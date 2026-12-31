package com.okie.pegasaurus;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.os.Bundle;
import android.text.InputType;
import android.widget.EditText;
import android.widget.LinearLayout;

/** "Is this link safe?" Paste a link/text, or share a text message to Pegasaurus. Never opens the link. */
public class LinkCheckActivity extends StepActivity {
    private EditText box;
    private LinearLayout out;

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        content.addView(text("Is this link or text safe?", 22, true));
        content.addView(text("Pegasus and most spyware get in through a link in a text, email or WhatsApp. Check it here "
                + "first. Pegasaurus reads the link WITHOUT opening it, so checking is always safe.\n\nTip: in Messages, "
                + "long-press a text → Share → Pegasaurus.", 14, false));
        box = new EditText(this);
        box.setHint("Paste a link or the whole message here");
        box.setMinLines(3);
        box.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        content.addView(box);
        LinearLayout row = new LinearLayout(this);
        row.addView(button("Paste", () -> {
            ClipboardManager cm = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
            ClipData cd = cm == null ? null : cm.getPrimaryClip();
            if (cd != null && cd.getItemCount() > 0) box.setText(cd.getItemAt(0).coerceToText(this));
        }));
        row.addView(button("Check it", this::run));
        content.addView(row);
        out = new LinearLayout(this);
        out.setOrientation(LinearLayout.VERTICAL);
        content.addView(out);

        Intent i = getIntent();
        if (i != null && Intent.ACTION_SEND.equals(i.getAction())) {
            CharSequence t = null;
            try { t = i.getCharSequenceExtra(Intent.EXTRA_TEXT); } catch (Exception ignored) { }   // malformed extras from another app
            if (t != null) { box.setText(t.length() > MAX_BOX ? t.subSequence(0, MAX_BOX) : t); run(); }
        }
    }

    /** More than run() reads, so it notices and says that a long text was only partly checked. */
    private static final int MAX_BOX = 5000;

    private void run() {
        ThreatDb db = ThreatDb.get(this);
        String txt = box.getText().toString();
        boolean cut = txt.length() > 4000;
        if (cut) txt = txt.substring(0, 4000);   // keeps the check instant, whatever gets pasted or shared
        LinkCheck.Result r = LinkCheck.check(txt, h -> {
            ThreatDb.Family f = db.matchDomain(h);
            if (f != null) return LinkCheck.Known.of(f);
            String why = LiveRules.domainReason(this, h);
            return why == null ? null : LinkCheck.Known.spyware(why);
        });
        if (cut) r.flag(1, "This text is long: only the first 4,000 characters were checked. Delete the rest and paste just the part with the link");
        out.removeAllViews();
        int color = r.danger >= 3 ? 0xFFC62828 : r.danger == 2 ? 0xFFE65100 : r.danger == 1 ? 0xFFF9A825 : 0xFF2E7D32;
        LinearLayout c = card(color);
        c.addView(white(LinkCheck.verdict(r), 18, true));
        for (String why : r.reasons) c.addView(white("• " + why, 14, false));
        if (r.danger >= 2) c.addView(white("\nWhat to do: don't tap it, don't reply, delete the message. If it claims to be your "
                + "bank or a company, open their real app or type their website yourself. If you already tapped it: run "
                + "PROTECT ME now and change the password of whatever it asked you to log in to.", 14, false));
        else if (r.danger == 0 && !r.links.isEmpty())
            c.addView(white("\nNo check can promise a link is safe. Brand-new spyware links aren't on any list yet. "
                    + "If you weren't expecting it, don't open it.", 13, false));
        out.addView(c);
    }
}
