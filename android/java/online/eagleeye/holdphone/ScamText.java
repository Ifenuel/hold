package online.eagleeye.holdphone;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Local SMS and call-text checks. Same rules as Hold's /message checker. */
public final class ScamText {
    public static final class Finding {
        public final String code, severity, title, detail, advice;
        Finding(String code, String severity, String title, String detail, String advice) {
            this.code = code; this.severity = severity; this.title = title; this.detail = detail; this.advice = advice;
        }
    }
    public static final class AiStyle {
        public final String level, note;
        public final List<String> signals;
        AiStyle(String level, List<String> signals, String note) { this.level = level; this.signals = signals; this.note = note; }
    }
    public static final class Result {
        public final String verdict, kind, phone, callerNote;
        public final List<Finding> findings;
        public final AiStyle aiStyle;
        Result(String verdict, String kind, String phone, List<Finding> findings, AiStyle aiStyle, String callerNote) {
            this.verdict = verdict; this.kind = kind; this.phone = phone; this.findings = findings; this.aiStyle = aiStyle; this.callerNote = callerNote;
        }
    }
    private static final String[] AI_PHRASES = {
        "as an ai", "i hope this email finds you well", "i hope this message finds you well",
        "i wanted to reach out", "i wanted to follow up", "delve into", "delve into the",
        "it is important to note", "it is worth noting", "in today's fast-paced",
        "in today's digital", "navigate the complexities", "tapestry of", "testament to",
        "seamless experience", "seamless integration", "unlock the full potential",
        "elevate your", "leverage the power", "cutting-edge solution", "game-changer",
        "comprehensive solution", "streamline your", "empower you to", "foster a",
        "furthermore,", "moreover,", "in conclusion,", "please do not hesitate",
        "please don't hesitate", "thank you for your time and consideration",
        "i appreciate your prompt attention", "rest assured", "at your earliest convenience",
        "kindly note that", "it would be my pleasure", "i am reaching out to",
        "we are excited to announce", "i look forward to hearing from you"
    };
    private static final Pattern AI_EXTRA = Pattern.compile("\\b(delve|tapestry|testament|seamless|leverage|elevate|streamline|empower|foster|comprehensive|cutting-edge|furthermore|moreover)\\b");
    private static final Pattern WORDS = Pattern.compile("[A-Za-z0-9']+");
    private static final Pattern LINK = Pattern.compile("https?://[^\\s<>\"')]+");
    private static final Pattern SHORT_LINK = Pattern.compile("https?://(bit\\.ly|tinyurl\\.com|t\\.co|goo\\.gl|ow\\.ly|rb\\.gy|shorturl\\.at|s\\.id|cutt\\.ly)/");
    private static final Pattern ASK_DIRECT = Pattern.compile("\\b(share|send|tell|give|read|enter|forward|confirm|provide|type)\\b.{0,35}\\b(code|otp|o\\.t\\.p|one[- ]time (code|password)|pin|password|passcode|verification code|security code|cvv|card number|digits|numbers|4[- ]digit|6[- ]digit|last (four|4) digits of (your|the) card|(four|six|4|6) digits|digits sent to your phone|numbers sent to your phone|code (we|i) sent)\\b", Pattern.CASE_INSENSITIVE);
    private static final Pattern ASK_REVERSE = Pattern.compile("\\b(otp|code|pin|password|passcode|verification code|security code|cvv)\\b.{0,35}\\b(send|share|tell|give|read|forward)\\b.{0,15}\\b(me|us|here)\\b", Pattern.CASE_INSENSITIVE);
    private static final Pattern SECRET_WARNING = Pattern.compile("\\b(do not|don't|never|not)\\b.{0,25}\\b(share|send|tell|give|read|forward|disclose|reveal)\\b.{0,40}\\b(code|otp|pin|password|passcode|digits|numbers)\\b", Pattern.CASE_INSENSITIVE);
    private static final Pattern CARD_DETAILS = Pattern.compile("(last (four|4) digits of (your|the) card|\\bcvv\\b|card number|card pin)", Pattern.CASE_INSENSITIVE);
    private static final Pattern CARD_ASK = Pattern.compile("\\b(give|tell|send|share|read|confirm|provide|type)\\b", Pattern.CASE_INSENSITIVE);
    private static final Pattern REMOTE_ACCESS = Pattern.compile("(install|download|open|use).{0,45}(anydesk|teamviewer|quicksupport|quick support|rustdesk|remote (access|desktop)|screen share)|(anydesk|teamviewer|quicksupport|rustdesk).{0,45}(install|download|code|connect|access)|(allow|let) me (to )?(connect|access).{0,30}(phone|computer|account)", Pattern.CASE_INSENSITIVE);
    private static final Pattern URGENT_PAY = Pattern.compile("(send|transfer|pay|move).{0,40}(money|funds|deposit|balance|fee|tax|clearance)", Pattern.CASE_INSENSITIVE);
    private static final Pattern URGENT_WORD = Pattern.compile("\\b(now|immediately|today|urgent|account (will be|is) (blocked|closed|suspended)|avoid|before)\\b", Pattern.CASE_INSENSITIVE);
    private static final Pattern GIFT = Pattern.compile("(gift card|itunes card|google play card|steam card|amazon card)", Pattern.CASE_INSENSITIVE);
    private static final Pattern BUY_SEND = Pattern.compile("\\b(buy|send|give|share|code)\\b", Pattern.CASE_INSENSITIVE);
    private static final Pattern CRYPTO = Pattern.compile("(crypto|bitcoin|usdt|wallet|binance|trust wallet).{0,50}(send|transfer|invest|deposit|pay)|(send|transfer|invest|deposit|pay).{0,50}(crypto|bitcoin|usdt|wallet)", Pattern.CASE_INSENSITIVE);
    private static final Pattern CRYPTO_PROMISE = Pattern.compile("(profit|return|guaranteed|urgent|now|double|investment)", Pattern.CASE_INSENSITIVE);
    private static final Pattern BANK_IMPERSONATION = Pattern.compile("(safe account|safe custody account|bank officer|bank agent|account officer|fraud team|customer care|account will be (blocked|closed|suspended)|sim will be (blocked|deactivated)|line will be blocked)", Pattern.CASE_INSENSITIVE);
    private static final Pattern NEW_NUMBER = Pattern.compile("(new number|changed my number|this is my new|my phone is damaged|please save this number)", Pattern.CASE_INSENSITIVE);
    private static final Pattern PRIZE = Pattern.compile("(you have won|you won|lottery|prize|claim your|congratulations.{0,30}(won|selected)|package is waiting|package for you)", Pattern.CASE_INSENSITIVE);
    private static final Pattern ADVANCE_FEE = Pattern.compile("(pay|payment|fee|charge|tax|clearance|deposit|delivery fee|card details|bank details).{0,40}(claim|prize|package|parcel|delivery|release)|(claim|prize|package|parcel|delivery|release).{0,40}(pay|payment|fee|charge|tax|clearance|deposit|delivery fee)", Pattern.CASE_INSENSITIVE);
    private static final Pattern INVESTMENT = Pattern.compile("(invest|investment|trading|forex|binary option).{0,50}(guaranteed|profit|return|double|huge|risk[- ]free)", Pattern.CASE_INSENSITIVE);
    private static final Pattern CALL_BACK = Pattern.compile("(call (this|the) number|call us on|call me on|call back on|dial)", Pattern.CASE_INSENSITIVE);
    private static final Pattern CALL_BACK_CONTEXT = Pattern.compile("(bank|account|blocked|urgent|fraud|support|refund|transfer)", Pattern.CASE_INSENSITIVE);

    private ScamText() {}
    private static Finding f(String code, String severity, String title, String detail, String advice) { return new Finding(code, severity, title, detail, advice); }
    private static boolean has(Pattern p, String s) { return p.matcher(s).find(); }

    public static AiStyle aiStyle(String raw) {
        String low = (raw == null ? "" : raw).trim().toLowerCase(Locale.ROOT);
        Set<String> signals = new LinkedHashSet<>();
        for (String p : AI_PHRASES) if (low.contains(p)) signals.add(p);
        Matcher m = AI_EXTRA.matcher(low); while (m.find()) signals.add(m.group(1));
        int words = 0; Matcher w = WORDS.matcher(raw == null ? "" : raw); while (w.find()) words++;
        int score = signals.size(); double density = score / Math.max(1.0, words / 80.0);
        String level;
        if (words < 8) level = "low";
        else if (score >= 4 || (score >= 2 && density >= 1.4)) level = "high";
        else if (score >= 2 || (score == 1 && words >= 35)) level = "medium";
        else level = "low";
        List<String> out = new ArrayList<>(signals); if (out.size() > 8) out = out.subList(0, 8);
        return new AiStyle(level, out, "Style cues only. This is not proof that AI wrote the message. A person can write this way and AI can write in a plain style.");
    }

    public static Result analyze(String text, String kind, String phone) {
        String raw = text == null ? "" : text.trim(); String low = raw.toLowerCase(Locale.ROOT);
        kind = (kind == null ? "sms" : kind).toLowerCase(Locale.ROOT);
        phone = phone == null ? "" : phone.trim(); if (phone.length() > 40) phone = phone.substring(0, 40);
        List<Finding> findings = new ArrayList<>(); AiStyle ai = aiStyle(raw);
        if (raw.isEmpty()) {
            findings.add(f("empty_message", "medium", "No message text was given", "Paste the SMS or the call transcript.", "Paste the words you received or heard."));
            return new Result("CHECK", kind, phone, findings, ai, "call".equals(kind) || !phone.isEmpty() ? callerNote() : "");
        }
        boolean direct = has(ASK_DIRECT, low), reverse = has(ASK_REVERSE, low), warning = has(SECRET_WARNING, low);
        if ((direct && !warning) || (reverse && !warning)) findings.add(f("asks_for_secret", "high", "Someone asks for a code, PIN or password", "A real bank or service does not ask you to share a one-time code, PIN or password.", "Do not share it. End the call or message. Call the number on your bank card or the app."));
        if (has(CARD_DETAILS, low) && has(CARD_ASK, low) && !hasCode(findings, "asks_for_secret")) findings.add(f("asks_for_secret", "high", "Someone asks for your card details", "A caller or sender should not ask for your full card number, CVV or card PIN.", "Do not give card details. End the call and use your bank app or the number on your card."));
        if (has(REMOTE_ACCESS, low)) findings.add(f("remote_access", "high", "Someone asks you to install or allow a remote control app", "Scammers use remote control apps to take money from your phone or computer.", "Do not install anything or allow access. End the call and call your bank on its official number."));
        if (has(URGENT_PAY, low) && has(URGENT_WORD, low)) findings.add(f("urgent_payment", "high", "Someone pushes you to move money now", "Urgency and a demand to transfer money are common scam signs.", "Stop. Do not transfer money from a call or SMS. Confirm with your bank on its official number."));
        if (has(GIFT, low) && has(BUY_SEND, low)) findings.add(f("gift_card", "high", "Someone asks for a gift card or gift card code", "No bank, court, employer or tax office asks for payment by gift card.", "Do not buy or send the card code. Keep the message as evidence."));
        if (has(CRYPTO, low) && has(CRYPTO_PROMISE, low)) findings.add(f("crypto_promise", "high", "Someone promises profit and asks for crypto", "Guaranteed returns and crypto transfer requests are common investment scam signs.", "Do not send money or crypto. Check the company on a regulator register first."));
        if (has(BANK_IMPERSONATION, low)) findings.add(f("bank_impersonation", "medium", "The message pretends to be your bank or phone company", "Scammers copy bank and network warnings and then ask for a code or a transfer.", "Do not use the number or link in this message. Open your bank or network app yourself."));
        if (has(NEW_NUMBER, low)) findings.add(f("new_number", "medium", "Someone says they have a new number", "A stolen contact or fake account often starts with a new number.", "Call the person on the number you already have, not the new one."));
        if (has(PRIZE, low)) {
            findings.add(f("prize_bait", "medium", "The message says you won a prize or have a package", "Fake prizes and parcels ask for a fee or your card details.", "Do not pay a fee or give card details. Check with the company yourself."));
            if (has(ADVANCE_FEE, low)) findings.add(f("advance_fee", "high", "Someone asks you to pay a fee to get a prize or parcel", "A real prize or parcel does not need a payment before you receive it.", "Do not pay. Do not give card or bank details. Check with the company yourself."));
        }
        if (has(INVESTMENT, low)) findings.add(f("investment", "medium", "The message promises easy investment profit", "High or guaranteed returns are a common scam sign.", "Do not invest from a message. Check the company on a regulator register."));
        List<String> links = new ArrayList<>(); Matcher lm = LINK.matcher(raw); while (lm.find() && links.size() < 10) links.add(lm.group());
        if (has(SHORT_LINK, raw)) findings.add(f("short_link", "medium", "The message has a shortened link", "A shortened link hides the real site. Hold cannot see where it goes until it is opened.", "Do not open the link. Open the company app or type its address yourself."));
        if (has(CALL_BACK, low) && has(CALL_BACK_CONTEXT, low)) findings.add(f("call_back", "medium", "The message asks you to call a number in it", "The number in a scam message can lead to a fake support desk.", "Do not call the number in the message. Call the number on your bank card or the official app."));
        boolean high = false; for (Finding x : findings) if ("high".equals(x.severity)) high = true;
        String verdict = high ? "HOLD" : (!findings.isEmpty() ? "CHECK" : "OK");
        return new Result(verdict, kind, phone, findings, ai, "call".equals(kind) || !phone.isEmpty() ? callerNote() : "");
    }
    private static boolean hasCode(List<Finding> findings, String code) { for (Finding x : findings) if (x.code.equals(code)) return true; return false; }
    public static String callerNote() { return "Hold cannot check who is calling or listen to a live call. A phone number can be faked. Use the number on your bank card or the company app."; }
    public static String reasonLine(Result r) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < r.findings.size() && i < 2; i++) {
            if (i > 0) sb.append("; ");
            sb.append(r.findings.get(i).title);
        }
        return sb.toString();
    }
    public static String plainSummary(Result r) {
        StringBuilder sb = new StringBuilder(); sb.append(r.verdict).append("\n");
        if (r.callerNote != null && !r.callerNote.isEmpty()) sb.append(r.callerNote).append("\n\n");
        if (r.findings.isEmpty()) sb.append("No known scam sign found. This does not prove the message is safe. Never share a code, PIN or password.\n");
        for (Finding f : r.findings) { sb.append("[").append(f.severity.toUpperCase(Locale.ROOT)).append("] ").append(f.title).append("\n"); sb.append(f.detail).append("\n"); sb.append("Next step: ").append(f.advice).append("\n\n"); }
        sb.append("AI writing style check: ").append(aiLabel(r.aiStyle.level));
        if (r.aiStyle.signals != null && !r.aiStyle.signals.isEmpty()) { sb.append(" ("); for (int i = 0; i < Math.min(5, r.aiStyle.signals.size()); i++) { if (i > 0) sb.append(", "); sb.append(r.aiStyle.signals.get(i)); } sb.append(")"); }
        sb.append(". ").append(r.aiStyle.note); return sb.toString();
    }
    private static String aiLabel(String level) { if ("high".equals(level)) return "Many style cues"; if ("medium".equals(level)) return "Some style cues"; return "No strong style cues"; }
}
