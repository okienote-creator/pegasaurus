package com.okie.pegasaurus;

import android.os.Build;
import android.text.Html;

import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;

import com.okie.pegasaurus.Model.Finding;
import com.okie.pegasaurus.Model.ScanResult;
import com.okie.pegasaurus.Model.Sev;

/** Shareable text report and a saveable HTML report (useful as evidence). */
final class Report {
    private Report() {}

    static String when(long t) {
        return new SimpleDateFormat("MMM d, yyyy h:mm a", Locale.getDefault()).format(new Date(t));
    }

    static String device() {
        return Build.MANUFACTURER + " " + Build.MODEL + ", Android " + Build.VERSION.RELEASE
                + ", security patch " + Build.VERSION.SECURITY_PATCH;
    }

    static String toText(ScanResult r) {
        StringBuilder sb = new StringBuilder();
        sb.append("PEGASAURUS 2.0 SCAN REPORT\n").append(when(r.at)).append("\n").append(device()).append("\n\n");
        sb.append("VERDICT: ").append(r.verdict.headline).append(" (security score ").append(r.score).append("/100)\n");
        sb.append(r.summary).append("\n\n");
        for (Finding f : r.findings) {
            sb.append('[').append(f.sev.label.toUpperCase(Locale.ROOT)).append("] ").append(f.title).append('\n');
            sb.append("  ").append(f.detail).append('\n');
            for (String s : f.reasons) sb.append("   - ").append(s).append('\n');
            sb.append('\n');
        }
        sb.append("WHAT THIS SCAN CHECKED\n");
        for (String s : r.checked) sb.append(" - ").append(s).append('\n');
        sb.append("\nWHAT NO PHONE SCAN CAN SEE\n");
        for (String s : r.limits) sb.append(" - ").append(s).append('\n');
        sb.append("\nThreat list: ").append(r.threatListInfo).append('\n');
        return sb.toString();
    }

    private static String esc(String s) { return Html.escapeHtml(s == null ? "" : s); }

    private static String hex(int color) { return String.format("#%06X", color & 0xFFFFFF); }

    static String toHtml(ScanResult r) {
        StringBuilder sb = new StringBuilder();
        sb.append("<!DOCTYPE html><html><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>")
                .append("<title>Pegasaurus scan report</title><style>body{font:16px/1.5 sans-serif;max-width:800px;margin:2em auto;padding:0 1em;color:#222}")
                .append(".v{color:#fff;padding:1em;border-radius:10px;font-size:1.2em}.f{border-bottom:1px solid #ddd;padding:.7em 0}")
                .append(".b{color:#fff;border-radius:4px;padding:1px 8px;font-size:.8em;margin-right:.5em}li{font-size:.92em}</style></head><body>");
        sb.append("<h1>Pegasaurus scan report</h1><p>").append(esc(when(r.at))).append("<br>").append(esc(device())).append("</p>");
        sb.append("<div class='v' style='background:").append(hex(r.verdict.color)).append("'><b>").append(esc(r.verdict.headline))
                .append("</b> &middot; security score ").append(r.score).append("/100<br>").append(esc(r.summary)).append("</div>");
        for (Finding f : r.findings) {
            sb.append("<div class='f'><span class='b' style='background:").append(hex(f.sev.color)).append("'>")
                    .append(esc(f.sev.label)).append("</span><b>").append(esc(f.title)).append("</b><p>").append(esc(f.detail)).append("</p>");
            if (!f.reasons.isEmpty()) {
                sb.append("<ul>");
                for (String s : f.reasons) sb.append("<li>").append(esc(s)).append("</li>");
                sb.append("</ul>");
            }
            sb.append("</div>");
        }
        sb.append("<h2>What this scan checked</h2><ul>");
        for (String s : r.checked) sb.append("<li>").append(esc(s)).append("</li>");
        sb.append("</ul><h2>What no phone scan can see</h2><ul>");
        for (String s : r.limits) sb.append("<li>").append(esc(s)).append("</li>");
        sb.append("</ul><p style='color:#777'>Threat list: ").append(esc(r.threatListInfo)).append("</p></body></html>");
        return sb.toString();
    }

    static int count(ScanResult r, Sev s) {
        int n = 0;
        for (Finding f : r.findings) if (f.sev == s) n++;
        return n;
    }
}
