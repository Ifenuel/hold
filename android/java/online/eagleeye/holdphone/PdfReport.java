package online.eagleeye.holdphone;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;

/**
 * Builds a clean PDF report on the phone with no external library.
 * Text is drawn with the standard PDF Helvetica and Courier fonts.
 */
public final class PdfReport {
    private PdfReport() {}

    private static final float PAGE_W = 595.28f;
    private static final float PAGE_H = 841.89f;
    private static final String NAVY = "#0B1424";
    private static final String INK = "#0D1626";
    private static final String BLUE = "#1B2DFF";
    private static final String LIME = "#D8FF3E";
    private static final String MUTED = "#647089";
    private static final String MUTED_2 = "#8B96AB";
    private static final String CARD = "#F5F8FE";
    private static final String CARD_LINE = "#D9E3F3";
    private static final String RULE = "#E4EAF4";
    private static final String RED = "#D62B3A";
    private static final String AMBER = "#B77900";
    private static final String GREEN = "#0E8F63";

    public static byte[] build(long generatedAt, long lastScanAt, int total, int hold, int check, int clear,
                               int scansRun, long emailAt, int emailTotal, int emailFlagged,
                               String[] clueTitles, int[] clueCounts,
                               String[] recentVerdicts, String[] recentSenders, String[] recentBodies) {
        Doc d = new Doc();
        d.drawPageOne(generatedAt, lastScanAt, total, hold, check, clear, clueTitles, clueCounts);
        d.y -= 26;
        d.section("ALL TIME");
        d.kv("Scans run", String.valueOf(scansRun));
        d.kv("Emails checked", String.valueOf(emailTotal));
        d.kv("Email alerts flagged", String.valueOf(emailFlagged));
        d.kv("Last email check", emailAt > 0 ? date(emailAt) : "No email check yet");
        d.y -= 22;

        d.section("RECENT FLAGGED MESSAGES");
        int count = recentVerdicts == null ? 0 : recentVerdicts.length;
        if (count == 0) {
            d.paragraph(36, "No HOLD or CHECK message is stored on this phone.", 9.5f, 495, MUTED, false, false);
        } else {
            for (int i = 0; i < count; i++) {
                String verdict = recentVerdicts[i] == null ? "CHECK" : recentVerdicts[i];
                String sender = recentSenders != null && i < recentSenders.length ? recentSenders[i] : "";
                String body = recentBodies != null && i < recentBodies.length ? recentBodies[i] : "";
                d.recentItem(verdict, sender, body);
            }
        }
        return d.finish();
    }

    private static String date(long ms) {
        if (ms <= 0) return "Not yet";
        return new SimpleDateFormat("d MMM yyyy, h:mm a", Locale.US).format(new Date(ms));
    }

    private static final class Doc {
        final List<StringBuilder> pages = new ArrayList<>();
        StringBuilder cur;
        float y;

        Doc() {
            newPage(true);
        }

        void newPage(boolean first) {
            cur = new StringBuilder();
            pages.add(cur);
            if (!first) {
                rect(0, PAGE_H - 44, PAGE_W, 44, NAVY);
                rect(36, PAGE_H - 28, 16, 16, BLUE);
                text("F2", 40.5f, PAGE_H - 23.5f, 11, "#FFFFFF", "H");
                text("F2", 58, PAGE_H - 24, 11, "#FFFFFF", "Hold");
                text("F3", 96, PAGE_H - 23, 7.2f, "#B6C4DB", "PHONE GUARD REPORT");
                y = PAGE_H - 74;
            }
        }

        void ensureSpace(float needed) {
            if (y - needed < 64) newPage(false);
        }

        void drawPageOne(long generatedAt, long lastScanAt, int total, int hold, int check, int clear,
                         String[] clueTitles, int[] clueCounts) {
            rect(0, PAGE_H - 92, PAGE_W, 92, NAVY);
            rect(36, PAGE_H - 56, 36, 36, BLUE);
            text("F2", 45.4f, PAGE_H - 33.5f, 21, "#FFFFFF", "H");
            text("F2", 84, PAGE_H - 35, 22, "#FFFFFF", "Hold");
            text("F3", 140, PAGE_H - 24, 7.6f, "#B6C4DB", "DIGITAL PROTECTION");
            text("F3", 402, PAGE_H - 31, 8.2f, "#B6C4DB", "PHONE GUARD REPORT");
            rect(36, PAGE_H - 96, 42, 4, LIME);

            text("F2", 36, PAGE_H - 132, 24, INK, "Phone Guard Report");
            text("F1", 36, PAGE_H - 148, 10.2f, MUTED, "Scan report from this phone");
            rightText("F3", PAGE_W - 36, PAGE_H - 130, 7.2f, MUTED_2, "GENERATED");
            rightText("F2", PAGE_W - 36, PAGE_H - 144, 8.8f, INK, date(generatedAt));

            float top = PAGE_H - 172;
            float bottom = top - 132;
            rect(36, bottom, PAGE_W - 72, 132, CARD);
            strokeRect(36, bottom, PAGE_W - 72, 132, CARD_LINE, 0.8f);

            text("F3", 54, top - 22, 7.4f, MUTED_2, "LAST SCAN");
            text("F2", 54, top - 39, 10.5f, lastScanAt > 0 ? INK : MUTED, lastScanAt > 0 ? date(lastScanAt) : "No scan yet");
            text("F2", 52, top - 78, 30, INK, format(total));
            text("F1", 54, top - 94, 9.4f, MUTED, "messages checked on this phone");
            line(352, top - 22, 352, bottom + 22, CARD_LINE, 0.8f);

            summaryRow(top - 30, "HOLD", hold, RED);
            summaryRow(top - 61, "CHECK", check, AMBER);
            summaryRow(top - 92, "CLEAR", clear, GREEN);

            y = bottom - 28;
            section("CLUES FROM THE LAST SCAN");
            if (lastScanAt <= 0) {
                paragraph(36, "No scan has run on this phone yet. Open Scan and run a scan first.", 9.5f, 495, MUTED, false, false);
            } else if (clueTitles == null || clueTitles.length == 0) {
                paragraph(36, "No scam clue was found in the last scan.", 9.5f, 495, MUTED, false, false);
            } else {
                for (int i = 0; i < clueTitles.length; i++) {
                    ensureSpace(20);
                    rect(36, y - 3, 6, 6, BLUE);
                    String title = clueTitles[i] == null ? "Clue" : clueTitles[i];
                    text("F1", 50, y, 9.8f, INK, title);
                    int n = clueCounts != null && i < clueCounts.length ? clueCounts[i] : 0;
                    rightText("F2", PAGE_W - 36, y, 9.8f, INK, String.valueOf(n));
                    line(36, y - 7, PAGE_W - 36, y - 7, RULE, 0.6f);
                    y -= 17;
                }
            }
        }

        void summaryRow(float baseline, String label, int count, String color) {
            rect(374, baseline - 2, 6, 6, color);
            text("F2", 388, baseline, 8.6f, INK, label);
            rightText("F2", PAGE_W - 52, baseline - 2, 15, color, String.valueOf(count));
        }

        void section(String title) {
            ensureSpace(34);
            text("F3", 36, y, 8, MUTED_2, title);
            y -= 8;
            line(36, y, PAGE_W - 36, y, RULE, 0.8f);
            y -= 16;
        }

        void kv(String key, String value) {
            ensureSpace(18);
            text("F1", 36, y, 9.5f, MUTED, key);
            text("F2", 180, y, 9.5f, INK, value);
            y -= 16;
        }

        void recentItem(String verdict, String sender, String body) {
            ensureSpace(40);
            String color = "HOLD".equals(verdict) ? RED : ("OK".equals(verdict) ? GREEN : AMBER);
            rect(36, y - 1, 6, 6, color);
            text("F2", 50, y, 8.6f, color, verdict);
            String who = sender == null || sender.trim().isEmpty() ? "Unknown sender" : sender.trim();
            text("F2", 88, y, 9.4f, INK, who);
            y -= 12;
            String clean = body == null ? "" : body.replace('\n', ' ').replace('\r', ' ').trim();
            if (clean.length() > 240) clean = clean.substring(0, 237) + "...";
            y = paragraph(50, clean, 8.8f, 485, MUTED, false, false, y);
            y -= 8;
            line(36, y + 2, PAGE_W - 36, y + 2, RULE, 0.6f);
            y -= 12;
        }

        float paragraph(float x, String text, float size, float maxWidth, String color, boolean bold, boolean mono) {
            return paragraph(x, text, size, maxWidth, color, bold, mono, y);
        }

        float paragraph(float x, String text, float size, float maxWidth, String color, boolean bold, boolean mono, float startY) {
            float py = startY;
            for (String lineText : wrap(text == null ? "" : text, size, maxWidth, bold, mono)) {
                if (py - size < 64) newPage(false);
                py = y;
                text(bold ? "F2" : (mono ? "F3" : "F1"), x, py, size, color, lineText);
                py -= size * 1.35f;
                y = py;
            }
            return py;
        }

        List<String> wrap(String text, float size, float maxWidth, boolean bold, boolean mono) {
            List<String> lines = new ArrayList<>();
            String clean = text == null ? "" : text.replace('\n', ' ').replace('\r', ' ').trim();
            if (clean.isEmpty()) {
                lines.add("");
                return lines;
            }
            String[] words = clean.split(" ");
            StringBuilder line = new StringBuilder();
            for (String word : words) {
                if (word.isEmpty()) continue;
                String candidate = line.length() == 0 ? word : line + " " + word;
                if (width(candidate, size, bold, mono) <= maxWidth) {
                    line.setLength(0);
                    line.append(candidate);
                } else {
                    if (line.length() > 0) lines.add(line.toString());
                    line.setLength(0);
                    while (width(word, size, bold, mono) > maxWidth) {
                        int cut = Math.max(1, (int) (maxWidth / (0.56f * size)));
                        if (cut >= word.length()) break;
                        lines.add(word.substring(0, cut));
                        word = word.substring(cut);
                    }
                    line.append(word);
                }
            }
            if (line.length() > 0) lines.add(line.toString());
            if (lines.isEmpty()) lines.add("");
            return lines;
        }

        float width(String s, float size, boolean bold, boolean mono) {
            if (mono) return s.length() * size * 0.6f;
            float w = 0;
            for (int i = 0; i < s.length(); i++) {
                char c = s.charAt(i);
                float f;
                if (c == ' ') f = 0.28f;
                else if ("ilI.,:;'|!".indexOf(c) >= 0) f = 0.28f;
                else if ("mwMW".indexOf(c) >= 0) f = 0.84f;
                else if (c >= 'A' && c <= 'Z') f = 0.68f;
                else if (c >= '0' && c <= '9') f = 0.56f;
                else f = 0.51f;
                if (bold) f += 0.035f;
                w += f;
            }
            return w * size;
        }

        void text(String font, float x, float baseline, float size, String color, String s) {
            if (s == null || s.isEmpty()) return;
            cur.append("BT /").append(font).append(' ').append(num(size)).append(" Tf ")
                .append(rgb(color, false)).append(' ')
                .append(num(x)).append(' ').append(num(baseline)).append(" Td (")
                .append(esc(s)).append(") Tj ET\n");
        }

        void rightText(String font, float right, float baseline, float size, String color, String s) {
            if (s == null || s.isEmpty()) return;
            boolean bold = "F2".equals(font);
            boolean mono = "F3".equals(font);
            text(font, right - width(esc(s), size, bold, mono), baseline, size, color, s);
        }

        void rect(float x, float yy, float w, float h, String color) {
            cur.append(rgb(color, false)).append(' ')
                .append(num(x)).append(' ').append(num(yy)).append(' ')
                .append(num(w)).append(' ').append(num(h)).append(" re f\n");
        }

        void strokeRect(float x, float yy, float w, float h, String color, float lw) {
            cur.append("q ").append(rgb(color, true)).append(' ').append(num(lw)).append(" w ")
                .append(num(x)).append(' ').append(num(yy)).append(' ')
                .append(num(w)).append(' ').append(num(h)).append(" re S Q\n");
        }

        void line(float x1, float y1, float x2, float y2, String color, float lw) {
            cur.append("q ").append(rgb(color, true)).append(' ').append(num(lw)).append(" w ")
                .append(num(x1)).append(' ').append(num(y1)).append(" m ")
                .append(num(x2)).append(' ').append(num(y2)).append(" l S Q\n");
        }

        void footer(int n, int totalPages) {
            StringBuilder page = pages.get(n - 1);
            page.append("q ").append(rgb(RULE, true)).append(" 0.7 w 36 44 m ")
                .append(num(PAGE_W - 36)).append(" 44 l S Q\n");
            appendRawText(page, "F1", 36, 31, 7.5f, MUTED_2, "Hold Phone Guard. This report stays on this phone unless you share it.");
            String pageText = "Page " + n + " of " + totalPages;
            float w = width(pageText, 7.5f, false, false);
            appendRawText(page, "F1", PAGE_W - 36 - w, 31, 7.5f, MUTED_2, pageText);
        }

        void appendRawText(StringBuilder page, String font, float x, float baseline, float size, String color, String s) {
            page.append("BT /").append(font).append(' ').append(num(size)).append(" Tf ")
                .append(rgb(color, false)).append(' ')
                .append(num(x)).append(' ').append(num(baseline)).append(" Td (")
                .append(esc(s)).append(") Tj ET\n");
        }

        byte[] finish() {
            int n = pages.size();
            for (int i = 0; i < n; i++) footer(i + 1, n);
            List<byte[]> objs = new ArrayList<>();
            objs.add(ascii("<< /Type /Catalog /Pages 2 0 R >>"));
            StringBuilder kids = new StringBuilder();
            for (int i = 0; i < n; i++) {
                if (i > 0) kids.append(' ');
                kids.append(6 + 2 * i).append(" 0 R");
            }
            objs.add(ascii("<< /Type /Pages /Kids [" + kids + "] /Count " + n + " >>"));
            objs.add(ascii("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"));
            objs.add(ascii("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>"));
            objs.add(ascii("<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>"));
            for (int i = 0; i < n; i++) {
                int contentObj = 7 + 2 * i;
                objs.add(ascii("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 " + num(PAGE_W) + " " + num(PAGE_H)
                    + "] /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents "
                    + contentObj + " 0 R >>"));
                byte[] content = ascii(pages.get(i).toString());
                ByteArrayOutputStream stream = new ByteArrayOutputStream();
                writeAscii(stream, "<< /Length " + content.length + " >>\nstream\n");
                stream.write(content, 0, content.length);
                writeAscii(stream, "endstream");
                objs.add(stream.toByteArray());
            }

            ByteArrayOutputStream out = new ByteArrayOutputStream();
            writeAscii(out, "%PDF-1.4\n");
            out.write('%');
            out.write(0xE2);
            out.write(0xE3);
            out.write(0xCF);
            out.write(0xD3);
            out.write('\n');
            int[] offsets = new int[objs.size() + 1];
            for (int i = 0; i < objs.size(); i++) {
                offsets[i + 1] = out.size();
                writeAscii(out, (i + 1) + " 0 obj\n");
                byte[] body = objs.get(i);
                out.write(body, 0, body.length);
                writeAscii(out, "\nendobj\n");
            }
            int xref = out.size();
            writeAscii(out, "xref\n0 " + (objs.size() + 1) + "\n");
            writeAscii(out, "0000000000 65535 f \n");
            for (int i = 1; i <= objs.size(); i++) {
                writeAscii(out, String.format(Locale.US, "%010d 00000 n \n", offsets[i]));
            }
            writeAscii(out, "trailer\n<< /Size " + (objs.size() + 1) + " /Root 1 0 R >>\nstartxref\n" + xref + "\n%%EOF\n");
            return out.toByteArray();
        }
    }

    private static byte[] ascii(String s) {
        return s.getBytes(StandardCharsets.ISO_8859_1);
    }

    private static void writeAscii(ByteArrayOutputStream out, String s) {
        byte[] b = ascii(s);
        out.write(b, 0, b.length);
    }

    private static String num(float v) {
        return String.format(Locale.US, "%.2f", v);
    }

    private static String rgb(String hex, boolean stroke) {
        String h = hex.startsWith("#") ? hex.substring(1) : hex;
        int r = Integer.parseInt(h.substring(0, 2), 16);
        int g = Integer.parseInt(h.substring(2, 4), 16);
        int b = Integer.parseInt(h.substring(4, 6), 16);
        return String.format(Locale.US, "%.3f %.3f %.3f %s", r / 255f, g / 255f, b / 255f, stroke ? "RG" : "rg");
    }

    static String esc(String s) {
        if (s == null) return "";
        StringBuilder b = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\r' || c == '\n' || c == '\t') {
                b.append(' ');
            } else if (c == '(' || c == ')' || c == '\\') {
                b.append('\\').append(c);
            } else if (c < 32 || c > 126) {
                if (c >= 160 && c <= 255) b.append(c);
                else if (c == '\u2018' || c == '\u2019') b.append('\'');
                else if (c == '\u201C' || c == '\u201D') b.append('"');
                else if (c == '\u2013' || c == '\u2014') b.append('-');
                else b.append('?');
            } else {
                b.append(c);
            }
        }
        return b.toString();
    }

    private static String format(int n) {
        return String.format(Locale.US, "%,d", n);
    }
}
