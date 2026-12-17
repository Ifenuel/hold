import online.eagleeye.holdphone.PdfReport;

import java.nio.charset.StandardCharsets;

public class PdfReportTest {
    private static void check(boolean ok, String msg) {
        if (!ok) throw new AssertionError(msg);
    }

    public static void main(String[] args) throws Exception {
        long now = 1797471600000L;
        byte[] pdf = PdfReport.build(now, now - 60000, 121, 2, 9, 110, 3, now - 120000, 24, 1,
            new String[]{"asks for secret code", "suspicious link", "urgent payment"},
            new int[]{4, 5, 2},
            new String[]{"HOLD", "CHECK"},
            new String[]{"+2348000000000", "Alert Desk <alert@bank.test>"},
            new String[]{"Your account is blocked. Share your OTP now.", "Send the gift card code (today) \\ now."});
        String text = new String(pdf, StandardCharsets.ISO_8859_1);
        check(text.startsWith("%PDF-1.4\n"), "PDF header");
        check(text.endsWith("%%EOF\n"), "PDF footer");
        check(text.contains("/Type /Catalog"), "catalog");
        check(text.contains("Phone Guard Report"), "title");
        check(text.contains("121"), "total count");
        check(text.contains("asks for secret code"), "clue");
        check(text.contains("Your account is blocked. Share your OTP now."), "recent message");
        check(text.contains("Send the gift card code") && text.contains("today") && text.contains("now.") && !text.contains("code (today)"), "message with special characters");
        check(text.contains("Page 1 of 1"), "page number");
        check(text.contains("startxref"), "xref");

        // Large input must spill to a second page with page numbers.
        String[] manyV = new String[12];
        String[] manyS = new String[12];
        String[] manyB = new String[12];
        for (int i = 0; i < 12; i++) {
            manyV[i] = "HOLD";
            manyS[i] = "+23480000000" + i;
            manyB[i] = "Message " + i + " from a scam sender asking for a code or payment right now.";
        }
        byte[] big = PdfReport.build(now, now, 300, 30, 20, 250, 8, 0, 0, 0,
            new String[]{"asks for secret code", "suspicious link"}, new int[]{50, 50},
            manyV, manyS, manyB);
        String bigText = new String(big, StandardCharsets.ISO_8859_1);
        check(bigText.contains("Page 1 of 2"), "multi-page numbering");

        byte[] empty = PdfReport.build(now, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            new String[0], new int[0], new String[0], new String[0], new String[0]);
        String emptyText = new String(empty, StandardCharsets.ISO_8859_1);
        check(emptyText.contains("No scan has run on this phone yet."), "empty state");

        // Verify the xref offsets point at the objects.
        int xref = text.lastIndexOf("startxref\n");
        check(xref > 0, "startxref present");
        int start = Integer.parseInt(text.substring(xref + 10, text.indexOf('\n', xref + 10)).trim());
        check(text.startsWith("xref", start), "xref offset");
        check(text.contains("trailer"), "trailer");
        System.out.println("PdfReportTest: 4 PDF cases passed (" + pdf.length + " bytes report, " + big.length + " bytes multi-page)");
    }
}
